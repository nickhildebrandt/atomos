// SPDX-License-Identifier: Apache-2.0

//! The feeds a scan reads, each by its publisher and where it is fetched
//! from, and the readers of each.
//!
//! | Feed | What it says | Its form |
//! | --- | --- | --- |
//! | [`Feed::Tracker`] | What each issue means for each Debian source package and release | JSON, served gzip-encoded |
//! | [`Feed::Osv`] | Every OSV record of one ecosystem: Debian 13's | a ZIP archive of JSON records |
//! | [`Feed::Nvd`] | The CVSS assessments of one year's CVEs | gzip of JSON, its `.meta` beside it |
//! | [`Feed::Kev`] | The CVEs known to be exploited in the wild | JSON |
//! | [`Feed::Epss`] | Every CVE's probability of exploitation | gzip of CSV |
//!
//! None of the five is signed by its publisher: each is fetched over TLS 1.3
//! from its publisher's own host, NVD's held to the SHA-256 its `.meta`
//! file says, and every one kept under its own SHA-256 -- named in a scan's
//! report, so that a scan can be made again from exactly the same feeds
//! ([`Kept`]).

use std::fmt;

use serde::{Deserialize, Serialize};

pub mod epss;
pub mod kev;
pub mod nvd;
pub mod osv;
pub mod tracker;
pub mod zip;

/// A feed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feed {
    /// Debian's security tracker's export.
    Tracker,
    /// OSV's records of one ecosystem, by OSV's name for it: `Debian:13`.
    Osv(String),
    /// NVD's feed of one year's CVEs.
    Nvd(u16),
    /// CISA's catalogue of known exploited vulnerabilities.
    Kev,
    /// FIRST's daily scores of the probability of exploitation.
    Epss,
}

/// The form a feed's document is published in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Form {
    /// JSON text.
    Json,
    /// A gzip file.
    Gzip,
    /// A ZIP archive.
    Zip,
}

/// Where each feed is fetched from: its publisher's, unless a test stands
/// up its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addresses {
    /// The tracker's export.
    pub tracker: String,
    /// OSV's bucket, to which an ecosystem's `/<ecosystem>/all.zip` is added.
    pub osv: String,
    /// NVD's feeds of version 2.0, to which `/nvdcve-2.0-<year>.json.gz`
    /// and `.meta` are added.
    pub nvd: String,
    /// CISA's catalogue.
    pub kev: String,
    /// FIRST's current scores.
    pub epss: String,
}

impl Default for Addresses {
    fn default() -> Self {
        Self {
            tracker: "https://security-tracker.debian.org/tracker/data/json".to_owned(),
            osv: "https://osv-vulnerabilities.storage.googleapis.com".to_owned(),
            nvd: "https://nvd.nist.gov/feeds/json/cve/2.0".to_owned(),
            kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
                .to_owned(),
            epss: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz".to_owned(),
        }
    }
}

impl Feed {
    /// Where it is fetched from, of `addresses`.
    #[must_use]
    pub fn url(&self, addresses: &Addresses) -> String {
        match self {
            Self::Tracker => addresses.tracker.clone(),
            Self::Osv(ecosystem) => format!("{}/{ecosystem}/all.zip", addresses.osv),
            Self::Nvd(year) => format!("{}/nvdcve-2.0-{year}.json.gz", addresses.nvd),
            Self::Kev => addresses.kev.clone(),
            Self::Epss => addresses.epss.clone(),
        }
    }

    /// The form its document is published in.
    #[must_use]
    pub fn form(&self) -> Form {
        match self {
            Self::Tracker | Self::Kev => Form::Json,
            Self::Nvd(_) | Self::Epss => Form::Gzip,
            Self::Osv(_) => Form::Zip,
        }
    }

    /// The feed a report names `name`: what [`fmt::Display`] writes.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "debian-security-tracker" => Some(Self::Tracker),
            "cisa-kev" => Some(Self::Kev),
            "first-epss" => Some(Self::Epss),
            _ => {
                if let Some(year) = name.strip_prefix("nvd-") {
                    return year.parse().ok().map(Self::Nvd);
                }
                let release = name.strip_prefix("osv-debian-")?;
                (!release.is_empty() && release.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| Self::Osv(format!("Debian:{release}")))
            }
        }
    }
}

impl fmt::Display for Feed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tracker => formatter.write_str("debian-security-tracker"),
            Self::Osv(ecosystem) => {
                write!(
                    formatter,
                    "osv-{}",
                    ecosystem.to_ascii_lowercase().replace(':', "-")
                )
            }
            Self::Nvd(year) => write!(formatter, "nvd-{year}"),
            Self::Kev => formatter.write_str("cisa-kev"),
            Self::Epss => formatter.write_str("first-epss"),
        }
    }
}

/// A feed as a scan took it: what a report names, and what a later scan is
/// held to when it is told to take the same.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Kept {
    /// The feed, by its name: `debian-security-tracker`, `nvd-2024`.
    pub feed: String,
    /// Where it was fetched from.
    pub url: String,
    /// The SHA-256 of its document, in lowercase hexadecimal: what it is
    /// kept under, and held to whenever it is read.
    pub sha256: String,
    /// How large its document is, in bytes.
    pub size: u64,
    /// When it was fetched, RFC 3339 in UTC.
    pub fetched: String,
    /// When its publisher says it last changed, as its `Last-Modified`
    /// says it, where it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    /// Its entity tag, as its publisher's `ETag` says it, where it says:
    /// what the next fetch asks whether it still is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_tag: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{Addresses, Feed, Form};

    #[test]
    fn every_feed_has_its_publishers_address_its_form_and_a_name_read_back() {
        let addresses = Addresses::default();
        for (feed, name, url, form) in [
            (
                Feed::Tracker,
                "debian-security-tracker",
                "https://security-tracker.debian.org/tracker/data/json",
                Form::Json,
            ),
            (
                Feed::Osv("Debian:13".to_owned()),
                "osv-debian-13",
                "https://osv-vulnerabilities.storage.googleapis.com/Debian:13/all.zip",
                Form::Zip,
            ),
            (
                Feed::Nvd(2024),
                "nvd-2024",
                "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz",
                Form::Gzip,
            ),
            (
                Feed::Kev,
                "cisa-kev",
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                Form::Json,
            ),
            (
                Feed::Epss,
                "first-epss",
                "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                Form::Gzip,
            ),
        ] {
            assert_eq!(feed.to_string(), name);
            assert_eq!(feed.url(&addresses), url);
            assert_eq!(feed.form(), form);
            assert_eq!(Feed::named(name), Some(feed));
        }
        for unknown in [
            "nvd-year",
            "osv-debian-",
            "osv-debian-x",
            "osv-alpine-3",
            "other",
        ] {
            assert_eq!(Feed::named(unknown), None, "{unknown}");
        }
    }
}
