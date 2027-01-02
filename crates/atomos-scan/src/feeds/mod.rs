// SPDX-License-Identifier: Apache-2.0

//! The feeds a scan reads, each by its publisher and where it is fetched
//! from, and the readers of each.
//!
//! | Feed | What it says | Its form |
//! | --- | --- | --- |
//! | [`Feed::Tracker`] | What each issue means for each Debian source package and release | JSON, served gzip-encoded |
//! | [`Feed::Osv`] | OSV's records of one ecosystem: a Debian release's, from the archive of every release's; the crates of `crates.io`, RustSec's and GitHub's advisories; Go's modules, Go's and GitHub's | a ZIP archive of JSON records |
//! | [`Feed::Nvd`] | The CVSS assessments of one year's CVEs | gzip of JSON, its `.meta` beside it |
//! | [`Feed::Kev`] | The CVEs known to be exploited in the wild | JSON |
//! | [`Feed::Epss`] | Every CVE's probability of exploitation | gzip of CSV |
//! | [`Feed::Chromium`] | Google's releases of Chromium's Stable channel for Linux: what an image's browser is held to (roadmap M4.257) | JSON, served gzip-encoded |
//!
//! None of the six is signed by its publisher: each is fetched over TLS 1.3
//! from its publisher's own host, NVD's held to the SHA-256 its `.meta`
//! file says, and every one kept under its own SHA-256 -- named in a scan's
//! report, so that a scan can be made again from exactly the same feeds
//! ([`Kept`]).
//!
//! **Current is judged by the content, not by the fetch.** A fetch, or a
//! `304 Not Modified`, shows a document reachable, not current: OSV stopped
//! writing `Debian:13/all.zip` on 2024-10-04 and went on serving it. So each
//! feed's content is dated by what it says of itself where its form says
//! anything ([`Feed::dating`]) and held to how long its publisher is known
//! to leave it unchanged ([`Feed::freshness_lifetime`], measurement 0135).

use std::fmt;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

pub mod epss;
pub mod kev;
pub mod nvd;
pub mod osv;
pub mod tracker;

/// The most a feed's document may be as it arrives, and as it is kept:
/// NVD's largest year is tens of megabytes compressed, its tracker's export
/// a hundred unpacked, OSV's archive of Debian some fifty.
pub const ARRIVING: u64 = 512 << 20;

/// The most a feed's document may unpack to: NVD's largest year is some
/// six hundred megabytes of JSON.
pub const UNPACKED: u64 = 2 << 30;

/// A feed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feed {
    /// Debian's security tracker's export.
    Tracker,
    /// OSV's records of one ecosystem, by OSV's name of it: a Debian
    /// release's, `Debian:13`, fetched from the archive OSV files every
    /// release of Debian under, `Debian/all.zip` -- it stopped writing an
    /// archive of a release alone, `Debian:13/all.zip`, on 2024-10-04 --
    /// and read for the release's records, one archive, one feed a
    /// release; the crates of Rust's registry, [`atomos_security_documents::osv::CRATES_IO`],
    /// from `crates.io/all.zip`: RustSec's advisories, GitHub's and the
    /// malicious crates OpenSSF's database names, each a record; and Go's
    /// modules, [`atomos_security_documents::osv::GO`], from `Go/all.zip`:
    /// Go's vulnerability database's records and GitHub's of Go's modules
    /// and standard library.
    Osv(String),
    /// NVD's feed of one year's CVEs.
    Nvd(u16),
    /// CISA's catalogue of known exploited vulnerabilities.
    Kev,
    /// FIRST's daily scores of the probability of exploitation.
    Epss,
    /// Google's releases of Chromium's Stable channel for Linux, as its
    /// release dashboard lists them
    /// ([`atomos_intake::chromiumdash::STABLE_LINUX`]): the maker's newest
    /// security release an image's browser is held to (roadmap M4.257).
    /// Taken where an image holds a browser ([`crate::browser`]).
    Chromium,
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
    /// OSV's bucket, to which an ecosystem's `/<ecosystem>/all.zip` is
    /// added: `/Debian/all.zip`.
    pub osv: String,
    /// NVD's feeds of version 2.0, to which `/nvdcve-2.0-<year>.json.gz`
    /// and `.meta` are added.
    pub nvd: String,
    /// CISA's catalogue.
    pub kev: String,
    /// FIRST's current scores.
    pub epss: String,
    /// Google's release dashboard, to which its listing of a channel's
    /// releases for a platform is added ([`Feed::url`]).
    pub chromiumdash: String,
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
            chromiumdash: "https://chromiumdash.appspot.com".to_owned(),
        }
    }
}

/// Where a feed's content says how current it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dating {
    /// Nowhere in it: its publisher's `Last-Modified`, as a fetch here
    /// received it. Debian's tracker's export, a map of packages, carries
    /// no date of its own.
    LastModified,
    /// The newest `modified` of the records of its ecosystem -- a Debian
    /// release's, `crates.io`'s or `Go`'s: OSV's archive, every record of
    /// which says when it last changed.
    NewestRecord,
    /// The catalogue's `dateReleased`.
    Released,
    /// The `score_date` its first line names.
    ScoreDate,
    /// NVD's newest publication: the `lastModifiedDate` of its feed of
    /// recent changes, rewritten every two hours. A year's own feed changes
    /// only when a CVE of that year does -- 2002's last on 2026-11-12 -- so
    /// its own date says how old that year is, not whether NVD still
    /// publishes.
    NewestPublication,
    /// The moment the newest release it lists came out: Google's listing of
    /// a channel's releases, which says no moment of its own and changes
    /// only when Google releases.
    NewestRelease,
}

impl fmt::Display for Dating {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LastModified => "its publisher's Last-Modified",
            Self::NewestRecord => "the newest modified of its ecosystem's records",
            Self::Released => "its dateReleased",
            Self::ScoreDate => "its score_date",
            Self::NewestPublication => "NVD's newest publication",
            Self::NewestRelease => "the newest release it lists",
        })
    }
}

impl Feed {
    /// Where its content says how current it is.
    #[must_use]
    pub fn dating(&self) -> Dating {
        match self {
            Self::Tracker => Dating::LastModified,
            Self::Osv(_) => Dating::NewestRecord,
            Self::Nvd(_) => Dating::NewestPublication,
            Self::Kev => Dating::Released,
            Self::Epss => Dating::ScoreDate,
            Self::Chromium => Dating::NewestRelease,
        }
    }

    /// How old its content may be and still be current: the longest its
    /// publisher was measured to leave it unchanged (measurement 0135). The
    /// tracker changed at least every 13 hours in the 77 days measured, OSV
    /// rewrites Debian's records every three, FIRST scores every day and NVD
    /// rewrites its recent changes every two hours: two days each, with
    /// room. CISA releases its catalogue only when it adds to it or mends
    /// it, went 18 days without at the longest since 2022 and 26 in its
    /// first winter: three weeks, a trade between the two (decision 0147).
    /// OSV's records of `crates.io` change only as advisories of crates are
    /// published or mended, and went at most 8.8 days without in the two
    /// years before 2026-12-22, 5.5 in the last of them: ten days
    /// (measurement 0197, decision 0287). Google released Chromium's
    /// Stable for Linux at least every 22 days since its weekly security
    /// updates began in 2023, its longest pauses over the summer and the
    /// year's end: four weeks (measurement 0479). OSV's records of `Go`
    /// went at most 5.7 days without one published or modified in the two
    /// years before 2026-12-30, 3.8 in the last of them: a week
    /// (measurement 0567).
    #[must_use]
    pub fn freshness_lifetime(&self) -> Duration {
        match self {
            Self::Osv(ecosystem) if ecosystem == atomos_security_documents::osv::CRATES_IO => {
                Duration::from_hours(10 * 24)
            }
            Self::Osv(ecosystem) if ecosystem == atomos_security_documents::osv::GO => {
                Duration::from_hours(7 * 24)
            }
            Self::Tracker | Self::Osv(_) | Self::Nvd(_) | Self::Epss => {
                Duration::from_hours(2 * 24)
            }
            Self::Kev => Duration::from_hours(21 * 24),
            Self::Chromium => Duration::from_hours(28 * 24),
        }
    }

    /// Where it is fetched from, of `addresses`.
    #[must_use]
    pub fn url(&self, addresses: &Addresses) -> String {
        match self {
            Self::Tracker => addresses.tracker.clone(),
            // The ecosystem's archive, where OSV files every release's
            // records (<https://google.github.io/osv.dev/data/>): a name of
            // no release, `crates.io`, `Go`, is its own.
            Self::Osv(ecosystem) => {
                let base = ecosystem
                    .split_once(':')
                    .map_or(ecosystem.as_str(), |(base, _)| base);
                format!("{}/{base}/all.zip", addresses.osv)
            }
            Self::Nvd(year) => format!("{}/nvdcve-2.0-{year}.json.gz", addresses.nvd),
            Self::Kev => addresses.kev.clone(),
            Self::Epss => addresses.epss.clone(),
            // The channel's releases, newest first, as many as about two
            // years of Stable hold: an image's browser behind by more is
            // said to be behind by at least the listing's first day.
            Self::Chromium => atomos_intake::chromiumdash::address(
                &addresses.chromiumdash,
                atomos_intake::chromiumdash::STABLE_LINUX,
            ),
        }
    }

    /// The form its document is published in.
    #[must_use]
    pub fn form(&self) -> Form {
        match self {
            Self::Tracker | Self::Kev | Self::Chromium => Form::Json,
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
            "google-chromium-releases" => Some(Self::Chromium),
            _ => {
                if let Some(year) = name.strip_prefix("nvd-") {
                    return year.parse().ok().map(Self::Nvd);
                }
                if name == "osv-crates.io" {
                    return Some(Self::Osv(
                        atomos_security_documents::osv::CRATES_IO.to_owned(),
                    ));
                }
                if name == "osv-go" {
                    return Some(Self::Osv(atomos_security_documents::osv::GO.to_owned()));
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
            Self::Osv(ecosystem) => write!(
                formatter,
                "osv-{}",
                ecosystem.to_ascii_lowercase().replace(':', "-")
            ),
            Self::Nvd(year) => write!(formatter, "nvd-{year}"),
            Self::Kev => formatter.write_str("cisa-kev"),
            Self::Epss => formatter.write_str("first-epss"),
            Self::Chromium => formatter.write_str("google-chromium-releases"),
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
    /// The SHA-256 of its document as its publisher sent it -- gzip-packed,
    /// where it was --, in lowercase hexadecimal, as the scan took it: what
    /// it is kept under, and what it is held to whenever it is read -- the
    /// store's bytes, or, of JSON the scan packed, what the reader says it
    /// read of them.
    pub sha256: String,
    /// How large its document is as its publisher sent it, in bytes.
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
    /// The moment its content is of, RFC 3339 in UTC, as [`Feed::dating`]
    /// says where it is read, where it says one: what a scan judges how
    /// current it is by. A report's word on it is never taken: a scan reads
    /// it from this machine's record of the document ([`crate::fetch`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dated: Option<String>,
}

/// The moment an RFC 3339 date-time names, at any offset and to any
/// fraction of a second: OSV's `2026-12-20T18:00:07.062642614Z`, CISA's
/// `2026-12-18T19:46:51.5617Z`, NVD's `2026-12-20T12:00:07-05:00`. Read by
/// jiff, which takes RFC 9557's extension of it as well -- a time zone
/// named in brackets after the offset -- the offset still deciding the
/// moment. None for anything else, a date-time of no offset among it.
#[must_use]
pub fn instant(text: &str) -> Option<SystemTime> {
    let timestamp: jiff::Timestamp = text.trim().parse().ok()?;
    SystemTime::try_from(timestamp).ok()
}

/// How far past this machine's clock the moment a feed's content says it
/// is of may lie and still be credible: the publisher's clock and this
/// machine's disagree, by seconds where both keep time.
/// Beyond it the moment is no moment -- a publisher's clock gone wrong, or
/// a date written to make a frozen feed look current -- and dates nothing
/// ([`credible`]).
pub const SKEW: Duration = Duration::from_hours(1);

/// `dated`, the moment a feed's content says it is of, where it is credible
/// at `now` by this machine's clock: no later than [`SKEW`] past it.
#[must_use]
pub fn credible(dated: Option<SystemTime>, now: SystemTime) -> Option<SystemTime> {
    dated.filter(|dated| *dated <= now + SKEW)
}

/// The moment an HTTP date names (RFC 9110, 5.6.7): `Sun, 20 Dec 2026
/// 17:44:58 GMT`, as a `Last-Modified` writes it -- the IMF-fixdate every
/// sender must write, read by the one reader of HTTP dates
/// ([`atomos_http::imf_fixdate`]). None for anything else, the obsolete
/// RFC 850 and asctime forms among it: a feed dated by one is undated
/// (decision 0147).
#[must_use]
pub fn of_http_date(text: &str) -> Option<SystemTime> {
    atomos_http::imf_fixdate(text)
        .map(|seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Addresses, Dating, Feed, Form, SKEW, credible, instant, of_http_date};

    #[test]
    fn each_feed_is_dated_where_its_content_says_and_held_to_its_publishers_lifetime() {
        let day = Duration::from_hours(24);
        for (feed, dating, said, lifetime) in [
            (
                Feed::Tracker,
                Dating::LastModified,
                "its publisher's Last-Modified",
                day * 2,
            ),
            (
                Feed::Osv("Debian:13".to_owned()),
                Dating::NewestRecord,
                "the newest modified of its ecosystem's records",
                day * 2,
            ),
            (
                Feed::Nvd(2002),
                Dating::NewestPublication,
                "NVD's newest publication",
                day * 2,
            ),
            (
                Feed::Osv("crates.io".to_owned()),
                Dating::NewestRecord,
                "the newest modified of its ecosystem's records",
                day * 10,
            ),
            (
                Feed::Osv("Go".to_owned()),
                Dating::NewestRecord,
                "the newest modified of its ecosystem's records",
                day * 7,
            ),
            (Feed::Kev, Dating::Released, "its dateReleased", day * 21),
            (Feed::Epss, Dating::ScoreDate, "its score_date", day * 2),
            (
                Feed::Chromium,
                Dating::NewestRelease,
                "the newest release it lists",
                day * 28,
            ),
        ] {
            assert_eq!(feed.dating(), dating, "{feed}");
            assert_eq!(dating.to_string(), said);
            assert_eq!(feed.freshness_lifetime(), lifetime, "{feed}");
        }
    }

    #[test]
    fn a_moment_is_read_as_each_publisher_writes_one_and_nothing_else() {
        // 2026-12-20T18:00:07Z, as OSV, NVD and HTTP write it.
        let moment = UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        assert_eq!(
            instant("2026-12-20T18:00:07.062642614Z"),
            Some(moment + Duration::from_nanos(62_642_614))
        );
        assert_eq!(instant(" 2026-12-20T13:00:07-05:00\r"), Some(moment));
        assert_eq!(of_http_date("Sun, 20 Dec 2026 18:00:07 GMT"), Some(moment));
        for unread in [
            "",
            "yesterday",
            "2026-12-20",
            "2026-12-20T18:00:07",
            "2026-13-01T00:00:00Z",
        ] {
            assert_eq!(instant(unread), None, "{unread:?}");
        }
        for unread in [
            "",
            "2026-12-20T18:00:07Z",
            "Sun, 32 Dec 2026 18:00:07 GMT",
            "Sunday, 20-Dec-26 18:00:07 GMT",
            "Sun Dec 20 18:00:07 2026",
            "Sun, 20 Dec 2026 18:00:07 +0000",
            "Mon, 20 Dec 2026 18:00:07 GMT",
        ] {
            assert_eq!(of_http_date(unread), None, "{unread:?}");
        }
    }

    #[test]
    fn a_moment_past_its_receipt_by_more_than_clocks_disagree_dates_nothing() {
        let received = UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        for credible_moment in [
            received - Duration::from_hours(24),
            received,
            received + SKEW,
        ] {
            assert_eq!(
                credible(Some(credible_moment), received),
                Some(credible_moment)
            );
        }
        let ahead = received + SKEW + Duration::from_secs(1);
        assert_eq!(credible(Some(ahead), received), None);
        assert_eq!(credible(None, received), None);
        // RFC 9557's time zone in brackets: the offset decides the moment.
        assert_eq!(
            instant("2026-12-20T19:00:07+01:00[Europe/Berlin]"),
            Some(received)
        );
    }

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
                "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip",
                Form::Zip,
            ),
            (
                Feed::Osv("crates.io".to_owned()),
                "osv-crates.io",
                "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
                Form::Zip,
            ),
            (
                Feed::Osv("Go".to_owned()),
                "osv-go",
                "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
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
            (
                Feed::Chromium,
                "google-chromium-releases",
                "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=120",
                Form::Json,
            ),
        ] {
            assert_eq!(feed.to_string(), name);
            assert_eq!(feed.url(&addresses), url);
            assert_eq!(feed.form(), form);
            assert_eq!(Feed::named(name), Some(feed));
        }
        // Every release of an ecosystem from the ecosystem's one archive.
        assert_eq!(
            Feed::Osv("Debian:12".to_owned()).url(&addresses),
            Feed::Osv("Debian:13".to_owned()).url(&addresses)
        );
        for unknown in [
            "nvd-year",
            "osv-debian",
            "osv-debian-",
            "osv-debian-x",
            "osv-alpine-3",
            "osv-crates",
            "osv-crates.io-1",
            "osv-golang",
            "osv-go-1",
            "other",
        ] {
            assert_eq!(Feed::named(unknown), None, "{unknown}");
        }
    }

    /// Agreement of two statements of the publishers: every address a scan
    /// fetches from on a machine is an HTTPS one whose host the scan's
    /// policy names, so that its client reaches each with nothing handed
    /// in. The oracle is the policy's list of hosts
    /// (`atomos_http_agent::policy::SCAN`).
    #[test]
    fn every_publisher_s_host_is_one_the_scan_s_policy_reaches() {
        let atomos_http_agent::policy::Reach::Named(named) =
            atomos_http_agent::policy::SCAN.reach()
        else {
            panic!("the scan's policy names its hosts")
        };
        let Addresses {
            tracker,
            osv,
            nvd,
            kev,
            epss,
            chromiumdash,
        } = Addresses::default();
        for address in [tracker, osv, nvd, kev, epss, chromiumdash] {
            let read = atomos_http_agent::Address::read(&address)
                .ok()
                .filter(|read| read.scheme() == "https")
                .unwrap_or_else(|| panic!("{address} is no HTTPS address"));
            assert!(
                named.contains(&read.host()),
                "{} of {address}: {named:?}",
                read.host()
            );
        }
    }
}
