// SPDX-License-Identifier: Apache-2.0

//! What a scan says: every image's findings, and the feeds they were found
//! by.
//!
//! As JSON, `atomos scan --json` writes it in a versioned envelope --
//! `{"version": 2, "result": ..., "warnings": [...]}`, the form roadmap
//! M3.19 is to give every command's answer -- its members named and its
//! values written as the API standard writes a resource's: `snake_case`,
//! nothing `null`, a list `[]` where it is empty. The `result` is read from
//! no clock but when each feed was fetched: the same images and the same
//! feeds make the same result, and a report names its feeds by their
//! digests, so that `atomos scan --feeds <report>` takes exactly those
//! again ([`read`]). The `warnings` are what the scan said beside it, each
//! by its identifier in the catalogue (decision 0042), as a build's record
//! keeps them.

use atomos_config::warnings::Warning;
use serde::{Deserialize, Serialize};

use crate::feeds::Kept;
use crate::finding::{Maintenance, Severity, Vulnerability};
use crate::matching::Unassessed;

/// The version of the report's form: raised only by a change a reader of
/// the last one would misread -- 2 since an image's `assessed` counts each
/// kind, a critical finding may hold nothing back, and an image's crates
/// have their `maintenance` (decision 0287).
pub const VERSION: u32 = 2;

/// A scan's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Every feed it took, by name.
    pub feeds: Vec<Kept>,
    /// Every image it scanned, in the order it was named.
    pub images: Vec<Image>,
}

/// What a scan found of one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    /// The bill of materials it was read from, as it was named.
    pub bill_of_materials: String,
    /// The image the bill describes, where it names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<Described>,
    /// The Debian release its packages are of, where it holds any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// How much of it was held to the feeds.
    pub assessed: Assessed,
    /// How many of its findings are of each severity, and how many hold
    /// the scan to failing.
    pub counts: Counts,
    /// Every vulnerability of its packages, most severe first.
    pub vulnerabilities: Vec<Vulnerability>,
    /// Every advisory of its crates that is no vulnerability -- a crate
    /// unmaintained, a notice -- by name: none holds it back.
    pub maintenance: Vec<Maintenance>,
    /// What of it could not be assessed, and why.
    pub unassessed: Vec<Unassessed>,
}

/// How much of an image a scan held to the feeds, by what a feed knows its
/// vulnerabilities by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Assessed {
    /// Debian's source packages, at each version: those of its Debian
    /// packages, and those of the upstream releases atomos built packages
    /// from.
    pub source_packages: usize,
    /// The crates of `crates.io` its programs are built from, at each
    /// version.
    pub crates: usize,
}

impl Assessed {
    /// Whether nothing was.
    #[must_use]
    pub fn none(self) -> bool {
        self.source_packages == 0 && self.crates == 0
    }
}

/// An image, as its bill of materials describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Described {
    /// Its name: its configuration's.
    pub name: String,
    /// Its SHA-256, where the bill names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// How many findings are of each severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Counts {
    /// Critical.
    pub critical: usize,
    /// High.
    pub high: usize,
    /// Medium.
    pub medium: usize,
    /// Low.
    pub low: usize,
    /// Negligible.
    pub negligible: usize,
    /// Of a severity nobody said yet.
    pub unknown: usize,
    /// Those that hold the scan to failing: the critical -- but those
    /// GitHub's rating alone ranks so -- and those known to be exploited that
    /// are not negligible ([`Vulnerability::blocking`]).
    pub blocking: usize,
}

impl Counts {
    /// The counts of `vulnerabilities`.
    #[must_use]
    pub fn of(vulnerabilities: &[Vulnerability]) -> Self {
        let mut counts = Self::default();
        for vulnerability in vulnerabilities {
            let count = match vulnerability.severity {
                Severity::Critical => &mut counts.critical,
                Severity::High => &mut counts.high,
                Severity::Medium => &mut counts.medium,
                Severity::Low => &mut counts.low,
                Severity::Negligible => &mut counts.negligible,
                Severity::Unknown => &mut counts.unknown,
            };
            *count += 1;
            counts.blocking += usize::from(vulnerability.blocking());
        }
        counts
    }
}

#[derive(Serialize)]
struct Answer<'a> {
    version: u32,
    result: &'a Report,
    warnings: Vec<Said<'a>>,
}

/// A warning, as an answer writes it: as a build's record does.
#[derive(Serialize)]
struct Said<'a> {
    id: &'static str,
    text: &'a str,
}

impl Report {
    /// The report as `--json` writes it, with what the scan said beside it,
    /// `warnings`, and its line's end.
    #[must_use]
    pub fn json(&self, warnings: &[Warning]) -> String {
        // Strings, numbers, booleans and lists of them: it serialises.
        let mut text = serde_json::to_string_pretty(&Answer {
            version: VERSION,
            result: self,
            warnings: warnings
                .iter()
                .map(|warning| Said {
                    id: warning.id(),
                    text: &warning.text,
                })
                .collect(),
        })
        .unwrap_or_default();
        text.push('\n');
        text
    }

    /// How many findings of every image hold the scan to failing.
    #[must_use]
    pub fn blocking(&self) -> usize {
        self.images.iter().map(|image| image.counts.blocking).sum()
    }
}

/// Why a report's feeds cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no report of `atomos scan --json`.
    #[error("it is no report of `atomos scan --json`: {why}")]
    Unread {
        /// What the reader said.
        why: String,
    },
    /// A report of another form than this atomos reads.
    #[error("it is a report of version {0}, and this atomos reads version {VERSION}")]
    Version(u32),
}

#[derive(Deserialize)]
struct Written {
    version: u32,
    result: WrittenResult,
}

#[derive(Deserialize)]
struct WrittenResult {
    feeds: Vec<Kept>,
}

/// The feeds the report `input` names: what a scan told to take the same
/// feeds again takes.
///
/// # Errors
///
/// [`Error`], for a document that is no report of this form.
pub fn read(input: &[u8]) -> Result<Vec<Kept>, Error> {
    let written: Written = serde_json::from_slice(input).map_err(|error| Error::Unread {
        why: atomos_error::said(&error),
    })?;
    if written.version != VERSION {
        return Err(Error::Version(written.version));
    }
    Ok(written.result.feeds)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Assessed, Counts, Described, Error, Image, Report, read};
    use crate::feeds::Kept;
    use crate::feeds::kev::Exploited;
    use crate::finding::{Affected, Severity, Status, Vulnerability};
    use crate::matching::{Reason, Unassessed};

    fn found(id: &str, severity: Severity, exploited: bool) -> Vulnerability {
        Vulnerability {
            id: id.to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "Debian:13".to_owned(),
                name: "openssh".to_owned(),
                version: "1".to_owned(),
                upstream: None,
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::new(),
            },
            status: Status::Unfixed,
            fixed: None,
            severity,
            cvss: None,
            exploited: exploited.then(|| Exploited {
                added: "2024-07-01".to_owned(),
                due: None,
                ransomware: false,
            }),
            epss: None,
            debian: None,
            advisory: None,
            description: String::new(),
            sources: ["osv-debian-13".to_owned()].into(),
        }
    }

    fn kept() -> Kept {
        Kept {
            feed: "cisa-kev".to_owned(),
            url: "https://www.cisa.gov/kev.json".to_owned(),
            sha256: "ab".repeat(32),
            size: 3,
            fetched: "2026-12-13T21:00:00Z".to_owned(),
            modified: None,
            entity_tag: Some("\"1\"".to_owned()),
            dated: Some("2026-12-11T20:18:40Z".to_owned()),
        }
    }

    #[test]
    fn findings_are_counted_by_severity_and_by_what_blocks() {
        let vulnerabilities = [
            found("CVE-1", Severity::Critical, false),
            found("CVE-2", Severity::High, true),
            found("CVE-3", Severity::Medium, false),
            found("CVE-4", Severity::Low, false),
            found("CVE-5", Severity::Negligible, true),
            found("CVE-6", Severity::Unknown, false),
            found("CVE-7", Severity::Unknown, false),
        ];
        assert_eq!(
            Counts::of(&vulnerabilities),
            Counts {
                critical: 1,
                high: 1,
                medium: 1,
                low: 1,
                negligible: 1,
                unknown: 2,
                blocking: 2,
            }
        );
    }

    #[test]
    fn a_report_is_written_as_the_standard_says_and_its_feeds_read_back() {
        let vulnerabilities = vec![found("CVE-1", Severity::Critical, false)];
        let report = Report {
            feeds: vec![kept()],
            images: vec![
                Image {
                    bill_of_materials: "gw.cdx.json".to_owned(),
                    image: Some(Described {
                        name: "gw".to_owned(),
                        sha256: Some("cd".repeat(32)),
                    }),
                    release: Some("trixie".to_owned()),
                    assessed: Assessed {
                        source_packages: 1,
                        crates: 2,
                    },
                    counts: Counts::of(&vulnerabilities),
                    vulnerabilities,
                    maintenance: Vec::new(),
                    unassessed: vec![Unassessed {
                        component: "a-crate".to_owned(),
                        reason: Reason::NoFeed,
                        why: "no feed".to_owned(),
                    }],
                },
                Image {
                    bill_of_materials: "empty.cdx.json".to_owned(),
                    image: None,
                    release: None,
                    assessed: Assessed::default(),
                    counts: Counts::default(),
                    vulnerabilities: Vec::new(),
                    maintenance: Vec::new(),
                    unassessed: Vec::new(),
                },
            ],
        };
        assert_eq!(report.blocking(), 1);
        let text = report.json(&[atomos_config::warnings::Warning::new(
            &atomos_config::warnings::NOT_ASSESSED,
            "gw: 1 component of `cargo`",
        )]);
        assert!(text.ends_with("}\n"));
        let written: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(written["version"], 2);
        assert_eq!(
            written["warnings"],
            serde_json::json!([{"id": "not-assessed", "text": "gw: 1 component of `cargo`"}])
        );
        let result = &written["result"];
        assert_eq!(
            result["feeds"][0],
            serde_json::json!({
                "feed": "cisa-kev", "url": "https://www.cisa.gov/kev.json",
                "sha256": "ab".repeat(32), "size": 3, "fetched": "2026-12-13T21:00:00Z",
                "entity_tag": "\"1\"", "dated": "2026-12-11T20:18:40Z"
            })
        );
        assert_eq!(result["images"][0]["image"]["name"], "gw");
        assert_eq!(result["images"][0]["counts"]["blocking"], 1);
        assert_eq!(result["images"][0]["unassessed"][0]["component"], "a-crate");
        assert_eq!(result["images"][0]["unassessed"][0]["reason"], "no_feed");
        assert_eq!(
            result["images"][0]["assessed"],
            serde_json::json!({"source_packages": 1, "crates": 2})
        );
        assert_eq!(
            result["images"][1],
            serde_json::json!({
                "bill_of_materials": "empty.cdx.json",
                "assessed": {"source_packages": 0, "crates": 0},
                "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0,
                           "unknown": 0, "blocking": 0},
                "vulnerabilities": [], "maintenance": [], "unassessed": []
            }),
            "nothing null, every list there"
        );
        assert_eq!(read(text.as_bytes()), Ok(vec![kept()]));
    }

    #[test]
    fn a_document_that_is_no_report_of_this_form_names_no_feeds() {
        let refused = read(b"{\"version\": 1}").expect_err("no result");
        assert!(
            refused
                .to_string()
                .starts_with("it is no report of `atomos scan --json`")
        );
        // An earlier form, and a later one: neither read.
        for version in [1, 3] {
            assert_eq!(
                read(
                    format!("{{\"version\": {version}, \"result\": {{\"feeds\": []}}}}").as_bytes()
                ),
                Err(Error::Version(version))
            );
        }
        assert_eq!(
            Error::Version(1).to_string(),
            "it is a report of version 1, and this atomos reads version 2"
        );
    }
}
