// SPDX-License-Identifier: Apache-2.0

//! CISA's catalogue of Known Exploited Vulnerabilities
//! (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`):
//! the CVEs CISA has evidence are exploited in the wild, each with when it
//! was added, the day by which a federal agency has to have mended it, and
//! whether it is known to be used in ransomware campaigns.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    /// Its version, as CISA numbers it: `2026.12.11`.
    pub version: String,
    /// Every entry, by its CVE.
    pub entries: BTreeMap<String, Exploited>,
}

/// What the catalogue says of one CVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Exploited {
    /// The day it was added, `2024-07-01`.
    pub added: String,
    /// The day by which CISA's directive has it mended, where it says one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due: Option<String>,
    /// Whether it is known to be used in ransomware campaigns.
    pub ransomware: bool,
}

/// Why the catalogue does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("CISA's catalogue of known exploited vulnerabilities does not read: {why}")]
pub struct Error {
    /// What the reader said.
    pub why: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Written {
    #[serde(rename = "catalogVersion")]
    version: String,
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "cveID")]
    cve: String,
    date_added: String,
    due_date: Option<String>,
    known_ransomware_campaign_use: Option<String>,
}

/// The catalogue `input` holds.
///
/// # Errors
///
/// [`Error`], for a document that is not the catalogue's shape.
pub fn read(input: impl std::io::Read) -> Result<Catalogue, Error> {
    let written: Written =
        serde_json::from_reader(std::io::BufReader::new(input)).map_err(|error| Error {
            why: atomos_journal::said(&error),
        })?;
    Ok(Catalogue {
        version: written.version,
        entries: written
            .vulnerabilities
            .into_iter()
            .map(|entry| {
                (
                    entry.cve,
                    Exploited {
                        added: entry.date_added,
                        due: entry.due_date.filter(|due| !due.is_empty()),
                        ransomware: entry.known_ransomware_campaign_use.as_deref() == Some("Known"),
                    },
                )
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::read;

    #[test]
    fn every_entry_is_read_by_its_cve_with_its_days_and_its_ransomware() {
        let catalogue = read(
            &br#"{"title": "CISA Catalog of Known Exploited Vulnerabilities",
                 "catalogVersion": "2026.12.11", "count": 2, "vulnerabilities": [
                {"cveID": "CVE-2024-3094", "vendorProject": "XZ", "dateAdded": "2024-04-01",
                 "dueDate": "2024-04-22", "knownRansomwareCampaignUse": "Unknown", "cwes": []},
                {"cveID": "CVE-2023-4966", "dateAdded": "2023-10-18", "dueDate": "",
                 "knownRansomwareCampaignUse": "Known"}]}"#[..],
        )
        .expect("the catalogue");
        assert_eq!(catalogue.version, "2026.12.11");
        let xz = &catalogue.entries["CVE-2024-3094"];
        assert_eq!(
            (xz.added.as_str(), xz.due.as_deref(), xz.ransomware),
            ("2024-04-01", Some("2024-04-22"), false)
        );
        let bleed = &catalogue.entries["CVE-2023-4966"];
        assert_eq!((bleed.due.as_deref(), bleed.ransomware), (None, true));
        let refused = read(&b"{\"vulnerabilities\": []}"[..]).expect_err("no version");
        assert!(refused.to_string().starts_with("CISA's catalogue"));
    }

    proptest! {
        #[test]
        fn any_bytes_end_in_a_catalogue_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(bytes.as_slice());
        }
    }
}
