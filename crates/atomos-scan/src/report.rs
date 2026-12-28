// SPDX-License-Identifier: Apache-2.0

//! What a scan says: every image's findings, and the feeds they were found
//! by.
//!
//! As JSON, `atomos scan --json` writes it in the one envelope of every
//! answer ([`atomos_output::envelope`], roadmap M3.19) -- `{"result": ...,
//! "findings": [...]}`, no version or format number in it before 1.0 -- its
//! members named and its values
//! written as the API standard writes a resource's: `snake_case`, nothing
//! `null`, a list `[]` where it is empty. The `result` is read from no clock
//! but when each feed was fetched: the same images and the same feeds make
//! the same result, and a report names its feeds by their digests, so that
//! `atomos scan --feeds <report>` takes exactly those again ([`read`]). The
//! `findings` are what the scan said beside it, each by its identifier and
//! kind in the catalogue (decision 0154), as a build's record keeps them.

use atomos_config::warnings::Said;
use atomos_output::envelope::{self, Finding};
use serde::{Deserialize, Serialize};

use crate::browser::Lag;
use crate::feeds::Kept;
use crate::finding::{Maintenance, Rating, Vulnerability};
use crate::matching::Unassessed;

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
    /// How many of its findings are of each rating, and how many are
    /// urgent.
    pub counts: Counts,
    /// Every vulnerability of its packages, of the greatest severity first.
    pub vulnerabilities: Vec<Vulnerability>,
    /// Every advisory of its crates that is no vulnerability -- a crate
    /// unmaintained, a notice -- by name: none holds it back.
    pub maintenance: Vec<Maintenance>,
    /// What of it could not be assessed, and why.
    pub unassessed: Vec<Unassessed>,
    /// Each document a supplier attached to a copy of it that holds
    /// something from every feed: what it declares and could not be
    /// assessed, or the document itself, unread -- a finding of its own,
    /// `supplier-document-unassessed`, and never the image's no verdict
    /// (decision 0281, R7).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supplied: Vec<crate::supplied::Unheld>,
    /// Each run of a scanner's log attached to a copy of it, with what it
    /// leaves open: a finding of its own of each run and copy,
    /// `scanner-results-open` where they bear on security or correctness
    /// and `scanner-results-noted` where they bear on neither (decision
    /// 0281, R7; roadmap M4.107).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub analysed: Vec<crate::supplied::Analysed>,
    /// How far each browser it carries is behind its maker's newest
    /// release (roadmap M4.257): one fact a browser, none where it carries
    /// none.
    pub browsers: Vec<Lag>,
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
    /// The modules of Go's the programs it downloaded link, at each version
    /// linked -- Go's standard library among them -- held to OSV's records
    /// of `Go`.
    pub go_modules: usize,
}

impl Assessed {
    /// Whether nothing was.
    #[must_use]
    pub fn none(self) -> bool {
        self.source_packages == 0 && self.crates == 0 && self.go_modules == 0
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

/// How many findings are of each rating.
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
    /// The urgent ([`Vulnerability::urgent`]), whatever their rating: what
    /// is mended first. What holds an image back is the software-advisory
    /// step's to say, by its levels (`crate::level`).
    pub urgent: usize,
}

impl Counts {
    /// The counts of `vulnerabilities`.
    #[must_use]
    pub fn of(vulnerabilities: &[Vulnerability]) -> Self {
        let mut counts = Self::default();
        for vulnerability in vulnerabilities {
            let count = match vulnerability.rating {
                Rating::Critical => &mut counts.critical,
                Rating::High => &mut counts.high,
                Rating::Medium => &mut counts.medium,
                Rating::Low => &mut counts.low,
                Rating::Negligible => &mut counts.negligible,
                Rating::Unknown => &mut counts.unknown,
            };
            *count += 1;
            counts.urgent += usize::from(vulnerability.urgent());
        }
        counts
    }
}

impl Report {
    /// The report as `--json` writes it, in the one envelope, with what the
    /// scan and the software-advisory step said beside it, `said`, as its
    /// findings (decision 0154): each of its severity where the risk
    /// analysis weighed one, and with the reason the machine's file
    /// acknowledged it with, where one answers it.
    ///
    /// # Errors
    ///
    /// [`atomos_json::Error`], where the report does not serialise.
    pub fn json(&self, said: &[Said]) -> Result<String, atomos_json::Error> {
        let findings: Vec<Finding<'_>> = said
            .iter()
            .map(|said| Finding {
                entry: said.warning.entry,
                subject: said.warning.subject.as_deref(),
                severity: said.warning.severity,
                text: &said.warning.text,
                because: said.because.as_deref(),
            })
            .collect();
        envelope::written(self, &findings)
    }
}

/// Why a report's feeds cannot be read: it is no report of `atomos scan
/// --json`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it is no report of `atomos scan --json`: {why}")]
pub struct Error {
    /// What the reader said.
    pub why: String,
}

#[derive(Deserialize)]
struct Written {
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
    let written: Written = atomos_json::from_slice(input).map_err(|error| Error {
        why: atomos_error::said(&error),
    })?;
    Ok(written.result.feeds)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Assessed, Counts, Described, Image, Report, read};
    use crate::feeds::Kept;
    use crate::feeds::kev::Exploited;
    use crate::finding::{Affected, Cvss, Rating, Status, Vulnerability};
    use crate::matching::{Reason, Unassessed};

    fn found(id: &str, rating: Rating, exploited: bool) -> Vulnerability {
        Vulnerability {
            id: id.to_owned(),
            aliases: BTreeSet::new(),
            package: Affected {
                ecosystem: "Debian:13".to_owned(),
                name: "openssh".to_owned(),
                version: "1".to_owned(),
                upstream: None,
                fork: None,
                binaries: BTreeSet::new(),
                carried_by: BTreeSet::new(),
                declared_by: std::collections::BTreeSet::new(),
            },
            status: Status::Unfixed,
            fixed: None,
            rating,
            cvss: None,
            nvd: None,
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
            statements: Vec::new(),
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
    fn findings_are_counted_by_rating_and_the_urgent_apart() {
        // Requirement: a report counts each rating, and the urgent findings
        // (the owner's words of 2026-12-23 04:01), which rank first.
        // Technique: partition, one finding of each rating, urgent by KEV or
        // by a CVSS score or not, and one listed in KEV that Debian holds
        // unimportant for its build -- counted, not urgent (the
        // coordinator's ruling of 2026-12-23 on review finding 2). Oracle:
        // the definition of urgent.
        let mut unimportant = found("CVE-8", Rating::Negligible, true);
        unimportant.debian = Some(crate::finding::Debian {
            urgency: crate::feeds::tracker::Urgency::Unimportant,
            scope: None,
            no_advisory: None,
        });
        let mut scored = found("CVE-1", Rating::Critical, false);
        scored.cvss = Some(Cvss {
            version: "3.1".to_owned(),
            vector: String::new(),
            score: 98,
            source: "nvd.nist.gov".to_owned(),
            primary: true,
        });
        let vulnerabilities = [
            scored,
            found("CVE-2", Rating::High, true),
            found("CVE-3", Rating::Medium, false),
            found("CVE-4", Rating::Low, false),
            found("CVE-5", Rating::Negligible, true),
            found("CVE-6", Rating::Unknown, false),
            found("CVE-7", Rating::Unknown, false),
            unimportant,
        ];
        assert_eq!(
            Counts::of(&vulnerabilities),
            Counts {
                critical: 1,
                high: 1,
                medium: 1,
                low: 1,
                negligible: 2,
                unknown: 2,
                urgent: 3,
            }
        );
    }

    /// A report of two images, one of them empty.
    fn of_two_images() -> Report {
        let vulnerabilities = vec![found("CVE-1", Rating::Critical, true)];
        Report {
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
                        go_modules: 3,
                    },
                    counts: Counts::of(&vulnerabilities),
                    vulnerabilities,
                    maintenance: Vec::new(),
                    unassessed: vec![Unassessed {
                        component: "a-crate".to_owned(),
                        reason: Reason::NoFeed,
                        why: "no feed".to_owned(),
                    }],
                    supplied: Vec::new(),
                    analysed: Vec::new(),
                    browsers: Vec::new(),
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
                    supplied: Vec::new(),
                    analysed: Vec::new(),
                    browsers: Vec::new(),
                },
            ],
        }
    }

    /// The findings a report of [`of_two_images`] says: one of each kind,
    /// the held one acknowledged.
    fn said_of_two_images() -> Vec<atomos_config::warnings::Said> {
        let said = |warning, because: Option<&str>| atomos_config::warnings::Said {
            warning,
            because: because.map(str::to_owned),
            lapsed: None,
        };
        vec![
            said(
                atomos_config::warnings::Warning::new(
                    &atomos_config::warnings::NOT_ASSESSED,
                    "gw: 1 component of `cargo`",
                ),
                None,
            ),
            said(
                atomos_config::warnings::Warning::new(
                    &atomos_config::warnings::FEEDS_REPRODUCED,
                    "a reproduction",
                )
                .weighed(atomos_catalogue::Severity::Low),
                None,
            ),
            said(
                atomos_config::warnings::Warning::held(
                    &atomos_config::warnings::KNOWN_VULNERABILITY,
                    "CVE-1",
                    "gw: CVE-1",
                )
                .of("CVE-1 openssh")
                .weighed(atomos_catalogue::Severity::High),
                Some("the daemon is not started"),
            ),
        ]
    }

    #[test]
    fn a_report_is_written_as_the_standard_says_and_its_feeds_read_back() {
        // Requirement: the report is the result of the one envelope, its
        // warnings the envelope's findings (roadmap M3.19, decision 0154),
        // and `--feeds` reads its feeds back. Technique: a report of two
        // images, one empty. Oracle: the API standard's form.
        let report = of_two_images();
        let text = report.json(&said_of_two_images()).expect("written");
        assert!(text.ends_with("}\n"));
        let written: atomos_json::Value = atomos_json::from_str(&text).expect("JSON");
        let members: std::collections::BTreeSet<&str> = written
            .as_object()
            .into_iter()
            .flat_map(|envelope| envelope.keys().map(String::as_str))
            .collect();
        assert_eq!(
            members,
            ["findings", "result"].into(),
            "no version before 1.0"
        );
        assert_eq!(
            written["findings"],
            atomos_json::json!([
                {"id": "not-assessed", "kind": "operational",
                 "text": "gw: 1 component of `cargo`"},
                {"id": "feeds-reproduced", "kind": "information", "severity": "low",
                 "text": "a reproduction"},
                {"id": "known-vulnerability", "kind": "held until acknowledged",
                 "subject": "CVE-1 openssh", "severity": "high", "text": "gw: CVE-1",
                 "because": "the daemon is not started"}
            ])
        );
        let result = &written["result"];
        assert_eq!(
            result["feeds"][0],
            atomos_json::json!({
                "feed": "cisa-kev", "url": "https://www.cisa.gov/kev.json",
                "sha256": "ab".repeat(32), "size": 3, "fetched": "2026-12-13T21:00:00Z",
                "entity_tag": "\"1\"", "dated": "2026-12-11T20:18:40Z"
            })
        );
        assert_eq!(result["images"][0]["image"]["name"], "gw");
        assert_eq!(result["images"][0]["counts"]["urgent"], 1);
        assert_eq!(result["images"][0]["unassessed"][0]["component"], "a-crate");
        assert_eq!(result["images"][0]["unassessed"][0]["reason"], "no_feed");
        assert_eq!(
            result["images"][0]["assessed"],
            atomos_json::json!({"source_packages": 1, "crates": 2, "go_modules": 3})
        );
        assert_eq!(
            result["images"][1],
            atomos_json::json!({
                "bill_of_materials": "empty.cdx.json",
                "assessed": {"source_packages": 0, "crates": 0, "go_modules": 0},
                "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0,
                           "unknown": 0, "urgent": 0},
                "vulnerabilities": [], "maintenance": [], "unassessed": [], "browsers": []
            }),
            "nothing null, every list there"
        );
        assert_eq!(read(text.as_bytes()), Ok(vec![kept()]));
    }

    #[test]
    fn a_document_that_is_no_report_of_this_form_names_no_feeds() {
        for refused in [&b"{\"findings\": []}"[..], b"[]", b"{\"result\": {}}"] {
            let refused = atomos_error::said(&read(refused).expect_err("no report"));
            assert!(
                refused.starts_with("it is no report of `atomos scan --json`: "),
                "{refused}"
            );
        }
        assert_eq!(
            read(b"{\"result\": {\"feeds\": []}, \"findings\": []}"),
            Ok(Vec::new())
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- no input, one byte --
    /// and partition, a feed's field missing, a field doubled and the
    /// feeds doubled, each on a line of its own. Oracle: specification --
    /// the report's form, each refused at the line of what refuses it.
    #[test]
    fn a_report_short_of_a_field_or_holding_one_twice_is_refused_at_its_line() {
        let refused = |input: &[u8]| atomos_error::said(&read(input).expect_err("refused"));
        assert_eq!(
            refused(b""),
            "it is no report of `atomos scan --json`: EOF while parsing a value at line 1 \
             column 0"
        );
        assert_eq!(
            refused(b"{"),
            "it is no report of `atomos scan --json`: EOF while parsing an object at line 1 \
             column 1"
        );
        let feed = "\"feed\": \"cisa-kev\", \"url\": \"https://www.cisa.gov/kev.json\", \
                    \"size\": 3, \"fetched\": \"2026-12-13T21:00:00Z\"";
        for (text, says) in [
            (
                format!("{{\"result\": {{\"feeds\": [\n\n{{{feed}}}\n]}}}}"),
                "missing field `sha256` at line 3 column ",
            ),
            (
                format!(
                    "{{\"result\": {{\"feeds\": [\n\n{{{feed}, \"sha256\": \"ab\", \"feed\": \"nvd\"}}\n]}}}}"
                ),
                "duplicate field `feed` at line 3 column ",
            ),
            (
                "{\"result\": {\"feeds\": [],\n\n\"feeds\": []}}".to_owned(),
                "duplicate field `feeds` at line 3 column ",
            ),
        ] {
            let said = refused(text.as_bytes());
            assert!(said.contains(says), "{text}: {said}");
        }
        // The images and the findings beside the feeds are the report's,
        // and a scan told to take its feeds reads none of them.
        assert_eq!(
            read(
                format!(
                    "{{\"findings\": [1], \"result\": {{\"images\": {{}}, \"feeds\": [{{{feed}, \
                     \"sha256\": \"ab\"}}]}}}}"
                )
                .as_bytes()
            )
            .map(|feeds| feeds.len()),
            Ok(1)
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- a feed's size of
    /// 2^64 - 1 bytes, the most its number holds, and one of 2^64, on a
    /// line of its own; a feed's address of 64 KiB. Oracle: specification
    /// -- a size is a count of 64 bits, the one bound of what a scan reads
    /// of a report: the largest is read, one past it refused at its line;
    /// a text has no bound on its length, so a report of any length is
    /// read back whole and equal, never cut.
    #[test]
    fn a_feed_s_size_reads_up_to_its_largest_and_its_text_at_any_length() {
        let feed = |size: &str| {
            format!(
                "{{\"result\": {{\"feeds\": [{{\"feed\": \"cisa-kev\", \"url\": \"u\", \"sha256\": \
                 \"ab\",\n\"size\": {size},\n\"fetched\": \"2026-12-13T21:00:00Z\"}}]}}}}"
            )
        };
        assert_eq!(
            read(feed("18446744073709551615").as_bytes())
                .map(|feeds| feeds.into_iter().map(|kept| kept.size).collect::<Vec<_>>()),
            Ok(vec![u64::MAX])
        );
        let refused = atomos_error::said(
            &read(feed("18446744073709551616").as_bytes()).expect_err("one past"),
        );
        assert!(
            refused.starts_with("it is no report of `atomos scan --json`: ")
                && refused.contains("expected u64 at line 2 column "),
            "{refused}"
        );
        let long = Kept {
            url: "u".repeat(64 * 1024),
            ..kept()
        };
        let report = Report {
            feeds: vec![long.clone()],
            images: Vec::new(),
        };
        let text = report.json(&[]).expect("written");
        assert!(text.len() > 64 * 1024, "{}", text.len());
        assert_eq!(read(text.as_bytes()), Ok(vec![long]));
    }

    /// Any feed a report names.
    fn any_feed() -> impl proptest::strategy::Strategy<Value = Kept> {
        use proptest::prelude::*;
        let optional = || proptest::option::of(".*");
        (
            (".*", ".*", ".*", any::<u64>(), ".*"),
            (optional(), optional(), optional()),
        )
            .prop_map(
                |((feed, url, sha256, size, fetched), (modified, entity_tag, dated))| Kept {
                    feed,
                    url,
                    sha256,
                    size,
                    fetched,
                    modified,
                    entity_tag,
                    dated,
                },
            )
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip
        /// -- the feeds of any report written are read back as they were.
        #[test]
        fn the_feeds_of_any_report_written_are_read_back_as_they_were(
            feeds in proptest::collection::vec(any_feed(), 0..4),
        ) {
            let report = Report { feeds, images: Vec::new() };
            let text = report.json(&[]).expect("written");
            proptest::prop_assert_eq!(read(text.as_bytes()), Ok(report.feeds));
        }
    }
}
