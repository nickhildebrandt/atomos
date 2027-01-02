// SPDX-License-Identifier: Apache-2.0

//! NVD's feeds of CVE records, version 2.0
//! (`https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz`):
//! for every CVE of a year, the CVSS assessments made of it -- NVD's own
//! (`Primary`), and those of the CVE's numbering authority (`Secondary`) --
//! in each version of CVSS, each with its vector and its base score. And
//! the file beside each feed, `.meta`, which says the feed's size and its
//! SHA-256 once it is unpacked ([`meta`]).
//!
//! Only the assessments are read, and every other part of a record --
//! descriptions, references, configurations -- passed over: a year's feed
//! is hundreds of megabytes, and a scan wants the score of a few hundred
//! CVEs of it. What is read is kept as [`Scored`], small enough to keep
//! between scans.

use serde::{Deserialize, Serialize};

pub mod meta;

/// The year of NVD's first feed, `nvdcve-2.0-2002`: it holds the CVEs
/// named for 1999 to 2002, and there is no feed of a year before it.
pub const FIRST: u16 = 2002;

/// A CVE's CVSS assessments, as a feed says them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scored {
    /// The CVE: `CVE-2024-6387`.
    pub id: String,
    /// Every assessment of it, in the feed's order of versions: 4.0,
    /// 3.1, 3.0, 2.0.
    pub assessments: Vec<Assessment>,
}

/// One CVSS assessment of a CVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    /// The version of CVSS: `4.0`, `3.1`, `3.0`, `2.0`.
    pub version: String,
    /// Its vector, as CVSS writes it.
    pub vector: String,
    /// Its base score, in tenths: 98 for 9.8.
    pub score: u8,
    /// Who made it, by NVD's identifier of its source: NVD's own, or the
    /// numbering authority's.
    pub source: String,
    /// Whether NVD made it itself (`Primary`), rather than taking the
    /// numbering authority's (`Secondary`).
    pub primary: bool,
}

atomos_error::error! {
    /// Why a feed does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is not a feed of version 2.0's shape.
        #[error("NVD's feed does not read: {why}")]
        Unread {
            /// What the reader said.
            why: String,
        },
        /// A base score outside CVSS's nought to ten.
        #[error("NVD's feed scores {id} {score}, outside CVSS's 0.0 to 10.0")]
        Score {
            /// The CVE.
            id: String,
            /// The score it says.
            score: String,
        },
    }
}

#[derive(Deserialize)]
struct Feed {
    vulnerabilities: Vec<Wrapped>,
}

#[derive(Deserialize)]
struct Wrapped {
    cve: Record,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    metrics: Metrics,
}

/// The CVSS metrics of a CVE, by version; every other kind NVD writes
/// beside them -- CISA's SSVC decisions, say -- passed over.
#[derive(Default, Deserialize)]
#[expect(
    clippy::struct_field_names,
    reason = "each is CVSS of one version, which is what the prefix says"
)]
struct Metrics {
    #[serde(rename = "cvssMetricV40", default)]
    cvss_4_0: Vec<Metric>,
    #[serde(rename = "cvssMetricV31", default)]
    cvss_3_1: Vec<Metric>,
    #[serde(rename = "cvssMetricV30", default)]
    cvss_3_0: Vec<Metric>,
    #[serde(rename = "cvssMetricV2", default)]
    cvss_2: Vec<Metric>,
}

#[derive(Deserialize)]
struct Metric {
    source: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "cvssData")]
    data: Data,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Data {
    version: String,
    vector_string: String,
    base_score: f64,
}

/// Every CVE a feed `input` holds, with its assessments, by CVE: read as it
/// streams in, a year's hundreds of megabytes never held, every part of a
/// record but its assessments passed over as it is read.
///
/// # Errors
///
/// [`Error`], for a document that is no feed of version 2.0, or that could
/// not be read, or a score outside CVSS's range.
pub fn read(input: impl std::io::Read) -> Result<Vec<Scored>, Error> {
    let feed: Feed = atomos_json::from_reader(std::io::BufReader::new(input)).map_err(|error| {
        Error::Unread {
            why: atomos_error::said(&error),
        }
    })?;
    feed.vulnerabilities
        .into_iter()
        .map(|Wrapped { cve }| {
            // In the order of CVSS's versions, newest first.
            let Metrics {
                cvss_4_0,
                cvss_3_1,
                cvss_3_0,
                cvss_2,
            } = cve.metrics;
            let assessments = [cvss_4_0, cvss_3_1, cvss_3_0, cvss_2]
                .into_iter()
                .flatten()
                .map(|metric| {
                    let tenths = (metric.data.base_score * 10.0).round();
                    if !(0.0..=100.0).contains(&tenths) {
                        return Err(Error::Score {
                            id: cve.id.clone(),
                            score: metric.data.base_score.to_string(),
                        });
                    }
                    Ok(Assessment {
                        version: metric.data.version,
                        vector: metric.data.vector_string,
                        // Within nought and a hundred, said above.
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "a whole number from nought to a hundred, checked above"
                        )]
                        score: tenths as u8,
                        source: metric.source,
                        primary: metric.kind == "Primary",
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            Ok(Scored {
                id: cve.id,
                assessments,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, read};

    const FEED: &str = r#"
      {"resultsPerPage": 2, "format": "NVD_CVE", "version": "2.0",
      "vulnerabilities": [
        {"cve": {"id": "CVE-2024-6387", "descriptions": [], "metrics": {
          "cvssMetricV2": [{"source": "nvd.nist.gov", "type": "Primary",
            "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C", "baseScore": 10.0},
            "baseSeverity": "HIGH"}],
          "cvssMetricV31": [{"source": "redhat.com", "type": "Secondary",
            "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "baseScore": 8.1, "baseSeverity": "HIGH"}}],
          "cvssMetricV40": [{"source": "nvd.nist.gov", "type": "Primary",
            "cvssData": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
              "baseScore": 8.9}}],
          "ssvcV203": [{"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
            "ssvcData": {"id": "CVE-2024-6387", "options": [{"exploitation": "active"}],
              "role": "CISA Coordinator", "version": "2.0.3"}}]}}},
        {"cve": {"id": "CVE-2026-1", "vulnStatus": "Received"}}
      ]}"#;

    #[test]
    fn every_assessment_is_read_newest_version_first() {
        let scored = read(FEED.as_bytes()).expect("a feed");
        assert_eq!(scored.len(), 2);
        let regression = &scored[0];
        assert_eq!(regression.id, "CVE-2024-6387");
        assert_eq!(
            regression
                .assessments
                .iter()
                .map(|assessment| (
                    assessment.version.as_str(),
                    assessment.score,
                    assessment.primary
                ))
                .collect::<Vec<_>>(),
            [("4.0", 89, true), ("3.1", 81, false), ("2.0", 100, true)]
        );
        assert_eq!(regression.assessments[1].source, "redhat.com");
        assert!(
            regression.assessments[1]
                .vector
                .starts_with("CVSS:3.1/AV:N")
        );
        assert!(scored[1].assessments.is_empty(), "a CVE not yet assessed");
    }

    #[test]
    fn a_feed_not_of_its_shape_or_with_a_score_out_of_range_is_refused() {
        let refused = read(&b"{}"[..]).expect_err("no vulnerabilities");
        assert!(
            refused
                .to_string()
                .starts_with("NVD's feed does not read: ")
        );
        let high = FEED.replace("\"baseScore\": 8.1", "\"baseScore\": 81");
        assert_eq!(
            read(high.as_bytes()),
            Err(Error::Score {
                id: "CVE-2024-6387".to_owned(),
                score: "81".to_owned()
            })
        );
        let low = FEED.replace("\"baseScore\": 8.1", "\"baseScore\": -1");
        assert!(matches!(read(low.as_bytes()), Err(Error::Score { .. })));
        assert_eq!(
            Error::Score {
                id: "CVE-1".to_owned(),
                score: "11".to_owned()
            }
            .to_string(),
            "NVD's feed scores CVE-1 11, outside CVSS's 0.0 to 10.0"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_an_nvd_feed_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(bytes.as_slice());
        }
    }
}
