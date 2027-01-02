// SPDX-License-Identifier: Apache-2.0

//! A record of OSV, the Open Source Vulnerability format (schema 1.x,
//! `https://ossf.github.io/osv-schema/`): one vulnerability, the packages it
//! affects in each ecosystem, and the versions it affects as ranges of
//! events.
//!
//! The format every ecosystem atomos reads advisories of speaks --
//! Debian's releases (`Debian:13`), Alpine's, the advisories of
//! `crates.io` -- so a record is read the same for each, and what a range
//! means is worked out as the specification evaluates it, by the
//! ecosystem's own order of versions, which the caller hands in: dpkg's for
//! Debian, SemVer's for crates. A field the reader does not need is passed
//! over; of what each database says beyond the schema
//! (`database_specific`), free in form by the schema, only what is read is
//! taken, where it is of the form expected ([`Specific`]).
//!
//! The record's identity is the feed's own (decision 0075): its `id`, its
//! `aliases` and its `upstream` are what joins two records of one
//! vulnerability, and nothing a document of a supplier's says of itself
//! (decision 0281, R1). Where the records come from -- OSV's archive of an
//! ecosystem, fetched and kept -- is the scan's (`atomos-scan`).

use std::cmp::Ordering;

use serde::Deserialize;

/// OSV's name of the ecosystem of Rust's registry: the crates of
/// `crates.io`, as a package URL `pkg:cargo/<name>@<version>` names one of
/// them.
pub const CRATES_IO: &str = "crates.io";

/// OSV's name of the ecosystem of Go's modules: Go's vulnerability
/// database's records (`GO-...`) and GitHub's of Go's modules, each
/// package a module by its path -- `github.com/containerd/containerd/v2`
/// -- and Go's standard library `stdlib`, at versions written as SemVer
/// without Go's leading `v` (`2.3.9`, `1.26.13`), as a package URL
/// `pkg:golang/<path>@<version>` names one of them.
pub const GO: &str = "Go";

/// The most a record may be, in bytes: a record of OSV is a few kilobytes,
/// the largest a few hundred.
pub const BYTES: u64 = 64 << 20;

/// One OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Record {
    /// Its identifier: `CVE-2024-6387`, `DSA-5724-1`, `RUSTSEC-2024-0001`.
    pub id: String,
    /// Other identifiers of the same vulnerability.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Identifiers of records about it that are not the same, an
    /// advisory that fixed it among them.
    #[serde(default)]
    pub related: Vec<String>,
    /// Identifiers of the records it was made from (schema 1.6's
    /// `upstream`): the CVEs an advisory of Debian's -- `DSA-5724-1`,
    /// `DEBIAN-CVE-2024-6387` -- is about.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// When it last changed, RFC 3339, as the schema requires every record
    /// to say: the newest of an ecosystem's records -- a Debian release's,
    /// `crates.io`'s -- says how current the archive is for it. Read where
    /// it is given; whether a record may lack it is for the reader of the
    /// archive to judge, by the ecosystem the archive is read for
    /// (`atomos-scan`).
    pub modified: Option<String>,
    /// When it was withdrawn, where it was: a record that no longer holds.
    pub withdrawn: Option<String>,
    /// Its one line, where it has one.
    pub summary: Option<String>,
    /// What it is.
    pub details: Option<String>,
    /// The packages it affects.
    #[serde(default)]
    pub affected: Vec<Affected>,
    /// How severe it is, as vectors of scoring systems: GitHub's CVSS of a
    /// record of GitHub's, RustSec's of one of RustSec's.
    #[serde(default)]
    pub severity: Vec<Scoring>,
    /// What its database says of it beyond the schema: GitHub's rating of
    /// it, for a record of GitHub's (`GHSA-...`).
    #[serde(default)]
    pub database_specific: Specific,
}

/// A vector of a scoring system, as a record gives it (`severity`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Scoring {
    /// The system and its version: `CVSS_V3`, `CVSS_V4`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The vector: `CVSS:3.1/AV:N/AC:L/...` (CVSS).
    #[serde(rename = "score")]
    pub vector: String,
}

/// What a database says of a record, or of a package a record affects,
/// beyond the schema (`database_specific`), as far as it is read.
///
/// The schema leaves the member's form to each database, so it is read
/// whatever it holds: a field that is not of the form expected says
/// nothing, and the record reads all the same.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Specific {
    /// GitHub's rating of a vulnerability, as its records write it:
    /// `CRITICAL`, `HIGH`, `MODERATE` or `LOW`.
    pub severity: Option<String>,
    /// RustSec's kind of an advisory that is no vulnerability --
    /// `unmaintained`, `unsound`, `notice` -- of a package it affects.
    pub informational: Option<String>,
    /// RustSec's categories of what an advisory is of a package it affects:
    /// `memory-corruption`, `malicious`.
    pub categories: Vec<String>,
}

impl<'de> Deserialize<'de> for Specific {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = atomos_json::Value::deserialize(deserializer)?;
        let text = |key: &str| {
            value
                .get(key)
                .and_then(atomos_json::Value::as_str)
                .map(str::to_owned)
        };
        Ok(Self {
            severity: text("severity"),
            informational: text("informational"),
            categories: value
                .get("categories")
                .and_then(atomos_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(atomos_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
        })
    }
}

/// A package a record affects, and which of its versions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Affected {
    /// The package, by its ecosystem and its name: none where the record
    /// names a repository by its commits alone (OSV's `GIT` ranges), read
    /// as a package of no ecosystem, which nothing matches.
    #[serde(default)]
    pub package: Package,
    /// The ranges of versions it affects.
    #[serde(default)]
    pub ranges: Vec<Range>,
    /// Versions it affects, each named.
    #[serde(default)]
    pub versions: Vec<String>,
    /// What its database says of it beyond the schema: RustSec's kind of
    /// an informational advisory, and its categories.
    #[serde(default)]
    pub database_specific: Specific,
}

/// A package, as OSV names one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Package {
    /// Its ecosystem: `Debian:13`, `crates.io`.
    pub ecosystem: String,
    /// Its name in that ecosystem: a Debian source package's.
    pub name: String,
}

/// A range of affected versions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Range {
    /// How its versions are ordered: `ECOSYSTEM` and `SEMVER` by version,
    /// `GIT` by commit, which a package's version cannot be held to.
    #[serde(rename = "type")]
    pub kind: String,
    /// What happens along it.
    #[serde(default)]
    pub events: Vec<Event>,
}

/// An event along a range: one of its four fields is given.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Event {
    /// The version from which it is affected; `0` for every version.
    pub introduced: Option<String>,
    /// The version from which it is fixed.
    pub fixed: Option<String>,
    /// The last version affected.
    pub last_affected: Option<String>,
    /// A version beyond which the range says nothing.
    pub limit: Option<String>,
}

atomos_error::error! {
    /// Why a record does not read.
    #[error("the OSV record does not read: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What the reader said.
        pub why: String,
    }
}

/// The OSV record `input` holds.
///
/// # Errors
///
/// [`Error`], for a document that is not a record, or larger than
/// [`BYTES`].
pub fn read(input: &[u8]) -> Result<Record, Error> {
    let bytes = u64::try_from(input.len()).unwrap_or(u64::MAX);
    if bytes > BYTES {
        return Err(Error {
            why: format!("it is {bytes} bytes, more than the {BYTES} a record is read to"),
        });
    }
    atomos_json::from_slice(input).map_err(|error| Error {
        why: atomos_error::said(&error),
    })
}

/// What an affected package says of the version an image holds: whether it
/// is affected, and the version that fixes it where one is said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The version is not affected.
    Unaffected,
    /// It is, and the version that fixes it, where one is said.
    Affected {
        /// The first fixed version above it, where a range says one.
        fixed: Option<String>,
    },
}

impl Affected {
    /// Whether the version held is affected, as OSV's specification
    /// evaluates it: named among the versions, or within a range of the
    /// ecosystem's order -- its events sorted, `introduced` opening it and
    /// `fixed`, `last_affected` or `limit` closing it. A `GIT` range says
    /// nothing of a package's version and is passed over.
    ///
    /// `held` says where the version held stands against a version of the
    /// ecosystem's, `order` how two of the ecosystem's stand: one order for
    /// a package of the ecosystem's own (`|other| order(version, other)`),
    /// and another for an upstream release held to the versions its
    /// ecosystem packages it at (the caller's order of an upstream
    /// release).
    #[must_use]
    pub fn verdict(
        &self,
        held: impl Fn(&str) -> Ordering,
        order: impl Fn(&str, &str) -> Ordering,
    ) -> Verdict {
        let named = self
            .versions
            .iter()
            .any(|named| held(named) == Ordering::Equal);
        let mut fixed = None;
        let mut affected = named;
        for range in self.ranges.iter().filter(|range| range.kind != "GIT") {
            let (within, fixing) = within(range, &held, &order);
            affected |= within;
            if within {
                fixed = fixed.or(fixing);
            }
        }
        if affected {
            Verdict::Affected { fixed }
        } else {
            Verdict::Unaffected
        }
    }
}

/// The order of two events' versions along a range: `0` before every
/// other, the rest in the ecosystem's `order`.
fn ranked(one: &str, other: &str, order: &impl Fn(&str, &str) -> Ordering) -> Ordering {
    match (one, other) {
        ("0", "0") => Ordering::Equal,
        ("0", _) => Ordering::Less,
        (_, "0") => Ordering::Greater,
        (one, other) => order(one, other),
    }
}

/// Whether the version `held` places is within `range`, and the version
/// that fixes it there: the first `fixed` after the `introduced` that
/// opened it.
fn within(
    range: &Range,
    held: &impl Fn(&str) -> Ordering,
    order: &impl Fn(&str, &str) -> Ordering,
) -> (bool, Option<String>) {
    // `0` is before every version, whatever the ecosystem's order says of
    // the text.
    let compared = |one: &str| {
        if one == "0" {
            Ordering::Greater
        } else {
            held(one)
        }
    };
    let mut events: Vec<&Event> = range.events.iter().collect();
    let key = |event: &Event| {
        event
            .introduced
            .clone()
            .or_else(|| event.fixed.clone())
            .or_else(|| event.last_affected.clone())
            .or_else(|| event.limit.clone())
            .unwrap_or_default()
    };
    events.sort_by(|one, other| ranked(&key(one), &key(other), order));
    let mut affected = false;
    for event in events {
        if let Some(introduced) = &event.introduced {
            if compared(introduced) != Ordering::Less {
                affected = true;
            }
        } else if let Some(fixed) = &event.fixed {
            if compared(fixed) == Ordering::Less {
                return (affected, affected.then(|| fixed.clone()));
            }
            affected = false;
        } else if let Some(last) = &event.last_affected {
            if compared(last) == Ordering::Greater {
                affected = false;
            }
        } else if let Some(limit) = &event.limit
            && compared(limit) != Ordering::Less
        {
            affected = false;
        }
    }
    (affected, None)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::{any, proptest};

    use super::{Affected, BYTES, Event, Scoring, Specific, Verdict, ranked, read};

    /// A record as OSV's archive of Debian 13 holds one, in short.
    const RECORD: &str = r#"{
      "id": "CVE-2024-6387", "schema_version": "1.6.0", "modified": "2024-09-18T03:26:40Z",
      "details": "A race condition in sshd's signal handler.",
      "related": ["DSA-5724-1", "USN-6859-1"],
      "affected": [
        {"package": {"name": "openssh", "ecosystem": "Alpine:v3.17"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.1"}]}]},
        {"package": {"name": "openssh", "ecosystem": "Debian:13"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.7"}]}],
         "versions": ["9.6"], "ecosystem_specific": {"urgency": "high"}}
      ]}"#;

    /// The order of the tests' versions: dotted numbers, each part a number
    /// and an empty one nought -- enough to hold the evaluation of a range,
    /// which takes any order.
    fn dotted(one: &str, other: &str) -> Ordering {
        let parts = |text: &str| -> Vec<u64> {
            text.split('.')
                .map(|part| part.parse().unwrap_or_default())
                .collect()
        };
        parts(one).cmp(&parts(other))
    }

    /// Where `version` stands against another of its ecosystem's versions.
    fn at(version: &str) -> impl Fn(&str) -> Ordering + '_ {
        move |other| dotted(version, other)
    }

    /// An affected package of `events`, `(kind, version)` each.
    fn ranged(kind: &str, events: &[(&str, &str)]) -> Affected {
        let events = events
            .iter()
            .map(|(field, version)| format!("{{\"{field}\": \"{version}\"}}"))
            .collect::<Vec<_>>()
            .join(", ");
        atomos_json::from_str(&format!(
            "{{\"package\": {{\"name\": \"p\", \"ecosystem\": \"Debian:13\"}}, \
             \"ranges\": [{{\"type\": \"{kind}\", \"events\": [{events}]}}]}}"
        ))
        .expect("an affected package")
    }

    #[test]
    fn a_record_is_read_with_each_package_it_affects() {
        // Requirement: an OSV record is read with its identity and every
        // package it affects (decision 0281, R2). Technique: an example of
        // each form OSV's archives hold. Oracle: OSV's schema 1.6.
        let record = read(RECORD.as_bytes()).expect("a record");
        assert_eq!(record.id, "CVE-2024-6387");
        assert_eq!(record.related, ["DSA-5724-1", "USN-6859-1"]);
        assert_eq!(record.modified.as_deref(), Some("2024-09-18T03:26:40Z"));
        assert!(
            record.aliases.is_empty()
                && record.upstream.is_empty()
                && record.withdrawn.is_none()
                && record.summary.is_none()
        );
        assert_eq!(
            record.details.as_deref(),
            Some("A race condition in sshd's signal handler.")
        );
        // OSV's record of Debian's advisory, as its archive of Debian 13
        // holds it: the CVEs it is about are its `upstream`.
        let advisory = read(
            br#"{"id": "DSA-5724-1", "modified": "2024-07-01T13:00:00Z",
                 "upstream": ["CVE-2024-6387", "DEBIAN-CVE-2024-6387"],
                 "affected": []}"#,
        )
        .expect("an advisory");
        assert_eq!(advisory.upstream, ["CVE-2024-6387", "DEBIAN-CVE-2024-6387"]);
        assert_eq!(record.affected.len(), 2);
        let debian = &record.affected[1];
        assert_eq!(
            (
                debian.package.ecosystem.as_str(),
                debian.package.name.as_str()
            ),
            ("Debian:13", "openssh")
        );
        assert_eq!(
            debian.verdict(at("9.2"), dotted),
            Verdict::Affected {
                fixed: Some("9.7".to_owned())
            }
        );
        assert_eq!(debian.verdict(at("9.9"), dotted), Verdict::Unaffected);
        // OSV's CVE-2016-0701, in its archive of Debian 13: a repository by
        // its commits, no package named.
        let unnamed = read(
            br#"{"id": "CVE-2016-0701", "modified": "2024-07-01T13:00:00Z",
                 "affected": [{"ranges": [{"type": "GIT",
                "repo": "https://github.com/openssl/openssl", "events": [{"introduced": "0"}]}]}]}"#,
        )
        .expect("a record of commits");
        assert_eq!(
            unnamed.affected[0].package.ecosystem, "",
            "matching no ecosystem"
        );
        let refused = read(b"{\"affected\": []}").expect_err("no identifier");
        assert!(
            refused
                .to_string()
                .starts_with("the OSV record does not read: ")
        );
        // A record that says no moment reads: whether it may is the
        // archive's to judge, by the release it is of.
        let undated = read(br#"{"id": "CVE-1", "affected": []}"#).expect("a record");
        assert_eq!(undated.modified, None);
    }

    #[test]
    fn what_a_database_says_beyond_the_schema_is_read_where_it_is_of_the_form_expected() {
        // Requirement: GitHub's rating and RustSec's kind of an advisory
        // are read, and a record reads whatever its database writes there
        // (roadmap M4.117). Technique: OSV's own records of crates.io, in
        // short, as its archive of 2026-12-22 held them, and members of
        // every other form. Oracle: the records, read by hand.
        let github = read(
            br#"{"id": "GHSA-43w2-9j62-hq99", "modified": "2025-01-01T00:00:00Z",
                 "severity": [{"type": "CVSS_V3",
                   "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                 "affected": [{"package": {"ecosystem": "crates.io", "name": "x"}}],
                 "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-77"]}}"#,
        )
        .expect("GitHub's record");
        assert_eq!(
            github.database_specific.severity.as_deref(),
            Some("CRITICAL")
        );
        assert_eq!(
            github.severity,
            [Scoring {
                kind: "CVSS_V3".to_owned(),
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_owned(),
            }]
        );
        assert_eq!(github.affected[0].database_specific, Specific::default());
        let rustsec = read(
            br#"{"id": "RUSTSEC-2025-0029", "modified": "2025-01-01T00:00:00Z",
                 "affected": [{"package": {"ecosystem": "crates.io", "name": "x"},
                   "database_specific": {"informational": "unsound",
                     "categories": ["memory-corruption"], "cvss": null}}]}"#,
        )
        .expect("RustSec's record");
        let specific = &rustsec.affected[0].database_specific;
        assert_eq!(specific.informational.as_deref(), Some("unsound"));
        assert_eq!(specific.categories, ["memory-corruption"]);
        assert_eq!(rustsec.database_specific.severity, None);
        assert_eq!(rustsec.severity, [], "RustSec's record of no vector");
        // Of no form expected: nothing said, the record read.
        for odd in [
            "null",
            r#""text""#,
            r#"{"severity": 9, "informational": ["unsound"], "categories": "malicious"}"#,
            r#"{"categories": ["malicious", 7]}"#,
        ] {
            let record = read(
                format!(
                    r#"{{"id": "X-1", "database_specific": {odd},
                        "affected": [{{"database_specific": {odd}}}]}}"#
                )
                .as_bytes(),
            )
            .expect("a record");
            let categories = if odd.contains("[\"malicious\", 7]") {
                vec!["malicious".to_owned()]
            } else {
                Vec::new()
            };
            for specific in [
                &record.database_specific,
                &record.affected[0].database_specific,
            ] {
                assert_eq!(
                    specific,
                    &Specific {
                        severity: None,
                        informational: None,
                        categories: categories.clone(),
                    },
                    "{odd}"
                );
            }
        }
    }

    #[test]
    fn an_advisory_that_carries_no_cve_is_read_by_its_own_identifier() {
        // Requirement: an advisory without a CVE identifier is read and
        // kept by its own (initstudy addendum: systemd's GitHub advisories
        // of 2026-08 have none, so Debian's tracker never sees them; OSV's
        // database holds none of the three either, 2026-12-23, so this is the
        // record as OSV writes one of a repository).
        // Technique: hostile-to-assumption partition, a record of no alias.
        // Oracle: OSV's schema -- `id` is any database's, `aliases`
        // optional.
        let record = read(
            br#"{"id": "GHSA-m8q3-73v4-wvg7", "modified": "2026-08-10T13:05:50Z",
                 "summary": "udev: local root execution via malicious iscsi devices",
                 "affected": [{"ranges": [{"type": "GIT",
                   "repo": "https://github.com/systemd/systemd",
                   "events": [{"introduced": "0"},
                              {"fixed": "d2d3aab7ab3267d75790d5375be15ea42b7e458b"}]}]}]}"#,
        )
        .expect("an advisory");
        assert_eq!(
            (
                record.id.as_str(),
                record.aliases.len(),
                record.upstream.len()
            ),
            ("GHSA-m8q3-73v4-wvg7", 0, 0)
        );
        assert_eq!(record.affected[0].ranges[0].kind, "GIT");
        assert_eq!(
            record.summary.as_deref(),
            Some("udev: local root execution via malicious iscsi devices")
        );
    }

    #[test]
    fn a_record_is_read_to_its_bound_and_refused_past_it() {
        // Requirement: every reader is bounded (decision 0281, R2).
        // Technique: boundary values, the bound and one past. Oracle: the
        // bound as stated.
        let record = br#"{"id": "CVE-1"}"#;
        let size = usize::try_from(BYTES).expect("small");
        let mut padded = record.to_vec();
        padded.resize(size, b' ');
        assert_eq!(
            read(&padded).map(|record| record.id),
            Ok("CVE-1".to_owned())
        );
        padded.push(b' ');
        assert_eq!(
            read(&padded).map_err(|error| error.to_string()),
            Err(format!(
                "the OSV record does not read: it is {} bytes, more than the {BYTES} a record \
                 is read to",
                size + 1
            ))
        );
    }

    #[test]
    fn nought_comes_before_every_version_and_the_rest_in_the_ecosystems_order() {
        // Requirement: OSV's `0` is before every version (OSV's schema,
        // `introduced`). Technique: each pair of nought and a version.
        // Oracle: the specification's evaluation.
        for (one, other, expected) in [
            ("0", "0", Ordering::Equal),
            ("0", "1.0", Ordering::Less),
            ("1.0", "0", Ordering::Greater),
            ("1.0", "1.2", Ordering::Less),
        ] {
            assert_eq!(ranked(one, other, &dotted), expected, "{one} {other}");
        }
    }

    #[test]
    fn a_range_is_evaluated_as_osvs_specification_says() {
        // Requirement: a range of events is evaluated as OSV's
        // specification says. Technique: each kind of event, alone and
        // combined. Oracle: the specification's evaluation.
        // Introduced and fixed twice: a regression in between.
        let regressed = ranged(
            "ECOSYSTEM",
            &[
                ("fixed", "3"),
                ("introduced", "2"),
                ("introduced", "5"),
                ("fixed", "6"),
            ],
        );
        for (version, verdict) in [
            ("1", Verdict::Unaffected),
            (
                "2",
                Verdict::Affected {
                    fixed: Some("3".to_owned()),
                },
            ),
            ("4", Verdict::Unaffected),
            (
                "5.1",
                Verdict::Affected {
                    fixed: Some("6".to_owned()),
                },
            ),
            ("7", Verdict::Unaffected),
        ] {
            assert_eq!(regressed.verdict(at(version), dotted), verdict, "{version}");
        }
        // Open-ended: affected from its start, with no fix.
        let open = ranged("ECOSYSTEM", &[("introduced", "0")]);
        assert_eq!(
            open.verdict(at("1"), dotted),
            Verdict::Affected { fixed: None }
        );
        // The last affected version and a limit close it.
        let last = ranged("SEMVER", &[("introduced", "1"), ("last_affected", "2")]);
        assert_eq!(
            last.verdict(at("2"), dotted),
            Verdict::Affected { fixed: None }
        );
        assert_eq!(last.verdict(at("2.1"), dotted), Verdict::Unaffected);
        let limited = ranged("ECOSYSTEM", &[("introduced", "0"), ("limit", "4")]);
        assert_eq!(
            limited.verdict(at("3"), dotted),
            Verdict::Affected { fixed: None }
        );
        assert_eq!(limited.verdict(at("4"), dotted), Verdict::Unaffected);
        // A commit's range says nothing of a version.
        let commits = ranged("GIT", &[("introduced", "0")]);
        assert_eq!(commits.verdict(at("1"), dotted), Verdict::Unaffected);
        // An event that names nothing changes nothing; a named version is
        // affected whatever the ranges say.
        let mut named = ranged("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2")]);
        named.ranges[0].events.push(Event::default());
        named.versions.push("9".to_owned());
        assert_eq!(
            named.verdict(at("9"), dotted),
            Verdict::Affected { fixed: None }
        );
        assert_eq!(
            named.verdict(at("1"), dotted),
            Verdict::Affected {
                fixed: Some("2".to_owned())
            }
        );
        // Two events from nought sort as equals.
        let twice = ranged(
            "ECOSYSTEM",
            &[("introduced", "0"), ("introduced", "0"), ("fixed", "1")],
        );
        assert_eq!(
            twice.verdict(at("0.5"), dotted),
            Verdict::Affected {
                fixed: Some("1".to_owned())
            }
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_record_or_its_error(bytes in any::<Vec<u8>>()) {
            // Requirement: no input makes the reader panic (CONTRIBUTING
            // §7). Technique: property over arbitrary bytes. Oracle: the
            // reader returns.
            let _ = read(&bytes);
        }

        #[test]
        fn a_version_is_affected_exactly_between_its_introduction_and_its_fix(
            introduced in 1u32..50, length in 1u32..50, version in 0u32..120
        ) {
            // Requirement: a range is evaluated as OSV's specification says.
            // Technique: property over generated ranges. Oracle: arithmetic
            // on the versions.
            let fixed = introduced + length;
            let range = ranged(
                "ECOSYSTEM",
                &[("introduced", &introduced.to_string()), ("fixed", &fixed.to_string())],
            );
            let affected = matches!(
                range.verdict(at(&version.to_string()), dotted),
                Verdict::Affected { .. }
            );
            proptest::prop_assert_eq!(affected, introduced <= version && version < fixed);
        }
    }
}
