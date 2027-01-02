// SPDX-License-Identifier: Apache-2.0

//! Debian's security tracker, as its JSON export says it
//! (`https://security-tracker.debian.org/tracker/data/json`).
//!
//! The authority on what a vulnerability means for a Debian package: for
//! every source package, every issue filed against it -- a CVE, or a
//! `TEMP-` name until it has one -- and for every release, whether it is
//! resolved and at which version, still open, or not yet looked at, how
//! urgent the security team holds it, and why no advisory is planned where
//! none is. A version of `0` resolved means the release was never affected.
//!
//! The reader is tolerant where the tracker may grow -- a field it does not
//! know is passed over, a status or an urgency it does not know is read as
//! the one that hides nothing (`undetermined`, `not yet assigned`) -- and
//! strict where a wrong reading would hide a finding: a release that is not
//! an object, a status that is not text, refuse the document.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// What the tracker says, by source package.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tracker {
    /// Every source package's issues, by the package's name.
    pub packages: BTreeMap<String, Vec<Issue>>,
}

/// One issue filed against a source package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// Its name: `CVE-2024-6387`, or `TEMP-0000000-1A2B3C` until it has a
    /// CVE's.
    pub name: String,
    /// What it is, as the tracker says it; empty where it says nothing.
    pub description: String,
    /// Whether an attacker needs to be on the machine or reaches it from
    /// anywhere, where the tracker says.
    pub scope: Option<Scope>,
    /// What it means for each release, by the release's codename.
    pub releases: BTreeMap<String, Assessment>,
}

/// Whether an issue is reached from the machine or from anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// From the machine.
    Local,
    /// From anywhere that reaches it.
    Remote,
}

/// What an issue means for one release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// Where it stands.
    pub status: Status,
    /// The version that fixes it, where it is resolved: `0` where the
    /// release was never affected.
    pub fixed: Option<String>,
    /// How urgent the security team holds it.
    pub urgency: Urgency,
    /// Why no advisory is planned, where none is: `postponed` to a point
    /// release, `ignored`.
    pub no_advisory: Option<String>,
}

/// Where an issue stands for a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Fixed at a version, or never there.
    Resolved,
    /// There, with no fix in the release.
    Open,
    /// Not yet looked at, or a status the reader does not know.
    Undetermined,
}

/// How urgent Debian's security team holds an issue: in a report, the
/// tracker's word in the API standard's form (`not_yet_assigned`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    /// Not a problem of Debian's build in practice: `unimportant`.
    Unimportant,
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
    /// The package has no security support in the release any more.
    EndOfLife,
    /// Not yet assigned, or an urgency the reader does not know.
    #[serde(rename = "not_yet_assigned")]
    Unassigned,
}

atomos_error::error! {
    /// Why the tracker's export does not read.
    #[error("the security tracker's data does not read: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What the reader said.
        pub why: String,
    }
}

#[derive(Deserialize)]
struct WrittenIssue {
    #[serde(default)]
    description: String,
    scope: Option<String>,
    #[serde(default)]
    releases: BTreeMap<String, WrittenAssessment>,
}

#[derive(Deserialize)]
struct WrittenAssessment {
    status: String,
    fixed_version: Option<String>,
    urgency: Option<String>,
    nodsa_reason: Option<String>,
}

/// What the tracker's JSON export `input` says of the source packages
/// `wanted`: read as it streams in -- the export is a hundred megabytes, of
/// which a scan wants the few hundred packages its images hold -- and every
/// other package passed over, held only to being JSON.
///
/// # Errors
///
/// [`Error`], for a document that is not the export's shape, or that could
/// not be read.
pub fn read(input: impl Read, wanted: &BTreeSet<String>) -> Result<Tracker, Error> {
    let refused = |error: atomos_json::Error| Error {
        why: error.to_string(),
    };
    let mut document = atomos_json::Deserializer::from_reader(BufReader::new(input));
    let written = Wanted(wanted).deserialize(&mut document).map_err(refused)?;
    document.end().map_err(refused)?;
    let packages = written
        .into_iter()
        .map(|(package, issues)| {
            let issues = issues
                .into_iter()
                .map(|(name, issue)| Issue {
                    name,
                    description: issue.description,
                    scope: match issue.scope.as_deref() {
                        Some("local") => Some(Scope::Local),
                        Some("remote") => Some(Scope::Remote),
                        _ => None,
                    },
                    releases: issue
                        .releases
                        .into_iter()
                        .map(|(release, written)| (release, assessed(written)))
                        .collect(),
                })
                .collect();
            (package, issues)
        })
        .collect();
    Ok(Tracker { packages })
}

/// The source packages a reading of the export keeps; the rest it passes
/// over as it reads them.
struct Wanted<'a>(&'a BTreeSet<String>);

impl<'de> DeserializeSeed<'de> for Wanted<'_> {
    type Value = BTreeMap<String, BTreeMap<String, WrittenIssue>>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Wanted<'_> {
    type Value = BTreeMap<String, BTreeMap<String, WrittenIssue>>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the export: an object of source packages")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut packages: A) -> Result<Self::Value, A::Error> {
        let mut kept = BTreeMap::new();
        while let Some(package) = packages.next_key::<String>()? {
            if self.0.contains(&package) {
                kept.insert(package, packages.next_value()?);
            } else {
                packages.next_value::<IgnoredAny>()?;
            }
        }
        Ok(kept)
    }
}

/// An issue's assessment for a release, as the export writes it.
fn assessed(written: WrittenAssessment) -> Assessment {
    Assessment {
        status: match written.status.as_str() {
            "resolved" => Status::Resolved,
            "open" => Status::Open,
            _ => Status::Undetermined,
        },
        fixed: written.fixed_version,
        urgency: match written.urgency.as_deref() {
            Some("unimportant") => Urgency::Unimportant,
            Some("low") => Urgency::Low,
            Some("medium") => Urgency::Medium,
            Some("high") => Urgency::High,
            Some("end-of-life") => Urgency::EndOfLife,
            _ => Urgency::Unassigned,
        },
        no_advisory: written.nodsa_reason.filter(|reason| !reason.is_empty()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{any, proptest};

    use super::{Scope, Status, Tracker, Urgency};

    /// What `input` says of every package a test names.
    fn read(input: &[u8]) -> Result<Tracker, super::Error> {
        let wanted: BTreeSet<String> = ["openssh", "zlib", "a"].map(str::to_owned).into();
        super::read(input, &wanted)
    }

    #[test]
    fn every_issue_is_read_with_what_it_means_for_each_release() {
        let tracker = read(
            br#"{"openssh": {
                "CVE-2024-6387": {"description": "regreSSHion", "scope": "remote",
                  "debianbug": 1, "releases": {
                    "trixie": {"status": "resolved", "repositories": {"trixie": "1:9.9p1-3"},
                               "fixed_version": "1:9.7p1-7", "urgency": "high"},
                    "bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3",
                                 "urgency": "high", "nodsa": "", "nodsa_reason": ""}}},
                "CVE-2008-3844": {"scope": "local", "releases": {
                    "trixie": {"status": "open", "urgency": "unimportant",
                               "nodsa": "Minor", "nodsa_reason": "ignored"}}},
                "TEMP-0000000-1": {"scope": "nowhere", "releases": {
                    "trixie": {"status": "pending-review", "urgency": "critical**"},
                    "forky": {"status": "undetermined", "urgency": "end-of-life"},
                    "sid": {"status": "open", "urgency": "low"},
                    "bullseye": {"status": "open", "urgency": "medium"}}}
            }, "zlib": {}, "openssl": {"CVE-1": {"releases": {"trixie": "unread"}}}}"#,
        )
        .expect("the export");
        assert_eq!(tracker.packages["zlib"], []);
        assert!(
            !tracker.packages.contains_key("openssl"),
            "a package not wanted is passed over, read as JSON alone"
        );
        let issues = &tracker.packages["openssh"];
        assert_eq!(
            issues
                .iter()
                .map(|issue| issue.name.as_str())
                .collect::<Vec<_>>(),
            ["CVE-2008-3844", "CVE-2024-6387", "TEMP-0000000-1"]
        );
        let regression = &issues[1];
        assert_eq!(regression.description, "regreSSHion");
        assert_eq!(regression.scope, Some(Scope::Remote));
        let trixie = &regression.releases["trixie"];
        assert_eq!(trixie.status, Status::Resolved);
        assert_eq!(trixie.fixed.as_deref(), Some("1:9.7p1-7"));
        assert_eq!(trixie.urgency, Urgency::High);
        assert_eq!(
            regression.releases["bookworm"].no_advisory, None,
            "an empty reason is none"
        );
        let ignored = &issues[0];
        assert_eq!(ignored.description, "", "no description, said as none");
        assert_eq!(ignored.scope, Some(Scope::Local));
        let trixie = &ignored.releases["trixie"];
        assert_eq!(
            (trixie.status, trixie.fixed.as_deref(), trixie.urgency),
            (Status::Open, None, Urgency::Unimportant)
        );
        assert_eq!(trixie.no_advisory.as_deref(), Some("ignored"));
        let unknown = &issues[2];
        assert_eq!(unknown.scope, None, "a scope the reader does not know");
        assert_eq!(
            (
                unknown.releases["trixie"].status,
                unknown.releases["trixie"].urgency
            ),
            (Status::Undetermined, Urgency::Unassigned),
            "what the reader does not know is read as what hides nothing"
        );
        assert_eq!(unknown.releases["forky"].urgency, Urgency::EndOfLife);
        assert_eq!(unknown.releases["sid"].urgency, Urgency::Low);
        assert_eq!(unknown.releases["bullseye"].urgency, Urgency::Medium);
    }

    #[test]
    fn a_document_not_of_the_exports_shape_is_refused() {
        for broken in [
            &b"[]"[..],
            br#"{"a": {"CVE-1": {"releases": {"trixie": "resolved"}}}}"#,
            br#"{"a": {"CVE-1": {"releases": {"trixie": {"status": 1}}}}}"#,
            br#"{"b": [1, 2}"#,
            br#"{"a": {}} trailing"#,
        ] {
            let refused = read(broken).expect_err("not the export");
            assert!(
                refused
                    .to_string()
                    .starts_with("the security tracker's data does not read: "),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_tracker_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(&bytes);
        }
    }
}
