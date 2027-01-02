// SPDX-License-Identifier: Apache-2.0

//! Google's published release data of Chromium: its release dashboard,
//! chromiumdash, as `fetch_releases` answers for one channel and one
//! platform --
//! `https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=100`
//! -- a JSON array of releases, the newest first, each with its version,
//! its milestone and the moment Google released it, in milliseconds since
//! the Unix epoch:
//!
//! ```json
//! [{"channel": "Stable", "milestone": 159, "platform": "Linux",
//!   "previous_version": "159.0.8154.107", "time": 1797536254705,
//!   "version": "159.0.8154.112", "hashes": {"chromium": "..."}}]
//! ```
//!
//! The one reader of the source (one reader per foreign source: decision
//! 0300 point 9): the software-advisory step reads it for how far an
//! image's browser is behind its maker (roadmap M4.257), and the coming
//! watch of every upstream is to read it for Chromium (02-watchall, roadmap
//! M24.9) rather than a reader of its own. It
//! answers or refuses and never asks the network itself; what it refuses
//! it says by the entry and the kind of fault:
//!
//! - a listing of another channel or platform than the one asked for, or
//!   of none at all: Google answers an empty array for a channel it does
//!   not ship on a platform -- Extended Stable on Linux -- and an empty
//!   listing says nothing of what its maker released;
//! - a version the intake cannot order ([`crate::version`]), or a milestone
//!   that is not the version's first number;
//! - a moment before the epoch or past what a civil date holds;
//! - one version listed twice: two moments for one release, neither told
//!   from the other.
//!
//! Fields Google adds -- the commits of each part (`hashes`), the branch's
//! position -- are passed over.

use std::collections::BTreeSet;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::Deserialize;

use crate::rule::Release;
use crate::version::{self, Unversioned, Version};

/// The most bytes a listing is read from: a release is about 600 bytes,
/// and a year of Stable about 60 releases.
pub const MAX_LISTING: usize = 4 << 20;

/// How many of a channel's releases a listing is asked for: about two
/// years of Stable, which has released about 60 a year since its weekly
/// security updates began in 2023.
pub const LISTED: usize = 120;

/// Where the dashboard at `dashboard` -- `https://chromiumdash.appspot.com`
/// -- lists `asked`'s newest [`LISTED`] releases.
#[must_use]
pub fn address(dashboard: &str, asked: Asked) -> String {
    format!(
        "{dashboard}/fetch_releases?channel={}&platform={}&num={LISTED}",
        asked.channel, asked.platform
    )
}

/// What a listing is asked for: a channel of one platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The channel, as Google names it: `Stable`.
    pub channel: &'static str,
    /// The platform, as Google names it: `Linux`.
    pub platform: &'static str,
}

/// Chromium's Stable channel for Linux: the one Google releases for the
/// platform atomos builds on. Its Extended Stable channel, a milestone
/// behind with fixes backported where they can be, is offered for Windows
/// and macOS alone.
pub const STABLE_LINUX: Asked = Asked {
    channel: "Stable",
    platform: "Linux",
};

/// A release, as the listing says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// Its version: `159.0.8154.112`.
    pub version: Version,
    /// When Google released it.
    pub at: Timestamp,
}

impl Published {
    /// Its milestone: the version's first number, `159`.
    #[must_use]
    pub fn milestone(&self) -> u64 {
        self.version.number(0)
    }

    /// The day it came out, in UTC.
    #[must_use]
    pub fn day(&self) -> Date {
        self.at.to_zoned_datetime(TimeZone::UTC).date()
    }
}

atomos_error::error! {
    /// Why a listing does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// It is larger than [`MAX_LISTING`].
        #[error("it is {0} bytes, more than a listing of releases is read from")]
        Large(usize),
        /// It is no JSON array of releases: why, and where.
        #[error("it is no listing of releases: {why}, at line {line}, column {column}")]
        Form {
            /// The kind of fault, in the one wording of JSON's faults.
            why: &'static str,
            /// The line, from one.
            line: usize,
            /// The column, from one.
            column: usize,
        },
        /// It lists no release.
        #[error("it lists no release of {channel} for {platform}")]
        Empty {
            /// The channel asked for.
            channel: &'static str,
            /// The platform asked for.
            platform: &'static str,
        },
        /// An entry of another channel or platform than the one asked for.
        #[error("release {entry} is of {channel} for {platform}, not the one asked for")]
        Another {
            /// The entry, from one.
            entry: usize,
            /// Its channel.
            channel: String,
            /// Its platform.
            platform: String,
        },
        /// An entry whose version is none the intake orders.
        #[error("release {entry} has no version the intake orders")]
        Version {
            /// The entry, from one.
            entry: usize,
            /// Why.
            #[source]
            why: Unversioned,
        },
        /// An entry whose milestone is not its version's first number.
        #[error("release {entry}, {version}, is said to be of milestone {milestone}")]
        Milestone {
            /// The entry, from one.
            entry: usize,
            /// Its version.
            version: String,
            /// The milestone it is said to be of.
            milestone: u64,
        },
        /// An entry whose moment is none a civil date holds.
        #[error("release {entry} came out at no moment a day holds: {milliseconds} ms")]
        Moment {
            /// The entry, from one.
            entry: usize,
            /// Its moment, as written.
            milliseconds: i64,
        },
        /// A version listed twice.
        #[error("release {entry}, {version}, is listed before")]
        Repeated {
            /// The entry, from one.
            entry: usize,
            /// Its version.
            version: String,
        },
    }
}

/// An entry as Google writes it: what is read of it.
#[derive(Deserialize)]
struct Entry {
    channel: String,
    platform: String,
    milestone: u64,
    time: i64,
    version: String,
}

/// The releases `input` lists for `asked`, the oldest version first.
///
/// # Errors
///
/// [`Unread`]: what makes it no listing of `asked`.
pub fn read(input: &[u8], asked: Asked) -> Result<Vec<Published>, Unread> {
    if input.len() > MAX_LISTING {
        return Err(Unread::Large(input.len()));
    }
    let entries: Vec<Entry> = atomos_json::from_slice(input).map_err(|error| Unread::Form {
        why: error.fault(),
        line: error.line(),
        column: error.column(),
    })?;
    if entries.is_empty() {
        return Err(Unread::Empty {
            channel: asked.channel,
            platform: asked.platform,
        });
    }
    let mut seen = BTreeSet::new();
    let mut releases = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let number = index + 1;
        if entry.channel != asked.channel || entry.platform != asked.platform {
            return Err(Unread::Another {
                entry: number,
                channel: entry.channel,
                platform: entry.platform,
            });
        }
        let version =
            version::read(&entry.version).map_err(|why| Unread::Version { entry: number, why })?;
        if entry.milestone != version.number(0) {
            return Err(Unread::Milestone {
                entry: number,
                version: entry.version,
                milestone: entry.milestone,
            });
        }
        let at = Timestamp::from_millisecond(entry.time)
            .ok()
            .filter(|at| *at >= Timestamp::UNIX_EPOCH)
            .ok_or(Unread::Moment {
                entry: number,
                milliseconds: entry.time,
            })?;
        if !seen.insert(version.canonical()) {
            return Err(Unread::Repeated {
                entry: number,
                version: entry.version,
            });
        }
        releases.push(Published { version, at });
    }
    releases.sort_by(|one, other| one.version.cmp(&other.version));
    Ok(releases)
}

/// `listed` as the intake's rule weighs each ([`crate::rule::due`]): its
/// version, the day it came out, and the day its milestone opened -- the
/// first day of a release of that milestone the listing holds.
#[must_use]
pub fn releases(listed: &[Published]) -> Vec<Release> {
    listed
        .iter()
        .map(|one| Release {
            version: one.version.clone(),
            published: one.day(),
            series_opened: listed
                .iter()
                .filter(|other| other.milestone() == one.milestone())
                .map(Published::day)
                .fold(one.day(), std::cmp::min),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;
    use proptest::prelude::{any, proptest};

    use super::{Asked, MAX_LISTING, STABLE_LINUX, Unread, address, read, releases};

    /// Verifies: REQ-DEP-276. Technique: partition. Oracle: specification.
    #[test]
    fn a_listing_is_asked_for_by_its_channel_its_platform_and_how_many() {
        // Oracle: the address Google's dashboard answers, as probed on
        // 2026-12-28.
        assert_eq!(
            address("https://chromiumdash.appspot.com", STABLE_LINUX),
            "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=120"
        );
    }

    /// A listing of `entries`, each `(channel, platform, milestone, time,
    /// version)`, as Google writes one, its other fields among them.
    fn listing(entries: &[(&str, &str, u64, i64, &str)]) -> Vec<u8> {
        let written: Vec<String> = entries
            .iter()
            .map(|(channel, platform, milestone, time, version)| {
                format!(
                    "{{\"channel\": \"{channel}\", \"chromium_main_branch_position\": 1739869, \
                     \"hashes\": {{\"chromium\": \"320e043c\"}}, \"milestone\": {milestone}, \
                     \"platform\": \"{platform}\", \"previous_version\": \"1.0\", \
                     \"time\": {time}, \"version\": \"{version}\"}}"
                )
            })
            .collect();
        format!("[{}]", written.join(", ")).into_bytes()
    }

    /// Verifies: REQ-DEP-276. The releases of the channel asked for, ordered as
    /// the intake orders versions, each with the day it came out in UTC
    /// (M4.257). Technique: known answer over Google's own entries of 2026-12
    /// (fetched 2026-12-28), newest first as Google lists them. Oracle: the
    /// dashboard's moments, converted by hand.
    #[test]
    fn a_listing_is_read_the_oldest_version_first_each_on_its_day_in_utc() {
        let read = read(
            &listing(&[
                ("Stable", "Linux", 159, 1_797_536_254_705, "159.0.8154.112"),
                ("Stable", "Linux", 159, 1_797_371_115_040, "159.0.8154.107"),
                ("Stable", "Linux", 158, 1_796_154_166_722, "158.0.8127.107"),
            ]),
            STABLE_LINUX,
        )
        .expect("a listing");
        let said: Vec<(String, u64, jiff::civil::Date)> = read
            .iter()
            .map(|one| (one.version.to_string(), one.milestone(), one.day()))
            .collect();
        assert_eq!(
            said,
            [
                ("158.0.8127.107".to_owned(), 158, date(2026, 12, 1)),
                ("159.0.8154.107".to_owned(), 159, date(2026, 12, 15)),
                ("159.0.8154.112".to_owned(), 159, date(2026, 12, 17)),
            ]
        );
        // A moment in the last millisecond of a day is of that day in UTC,
        // and one in the first millisecond of the next day of that day.
        let midnight = read_one(1_797_552_000_000 - 1);
        assert_eq!(midnight.day(), date(2026, 12, 17));
        assert_eq!(read_one(1_797_552_000_000).day(), date(2026, 12, 18));
    }

    /// The one release of a listing whose moment is `time`.
    fn read_one(time: i64) -> super::Published {
        read(
            &listing(&[("Stable", "Linux", 159, time, "159.0.8154.112")]),
            STABLE_LINUX,
        )
        .expect("a listing")
        .remove(0)
    }

    /// Verifies: REQ-DEP-276. The rule weighs each release with the day its
    /// series opened (`rule::Release`); a milestone's series opens with its first
    /// release the listing holds. Technique: partition -- the first release of
    /// a milestone, a later one, another milestone. Oracle: the days written by
    /// hand.
    #[test]
    fn a_milestone_opens_on_its_first_listed_release_s_day() {
        let read = read(
            &listing(&[
                ("Stable", "Linux", 159, 1_797_536_254_705, "159.0.8154.112"),
                ("Stable", "Linux", 159, 1_796_759_229_111, "159.0.8154.58"),
                ("Stable", "Linux", 158, 1_796_154_166_722, "158.0.8127.107"),
            ]),
            STABLE_LINUX,
        )
        .expect("a listing");
        let weighed: Vec<(String, jiff::civil::Date, jiff::civil::Date)> = releases(&read)
            .into_iter()
            .map(|release| {
                (
                    release.version.to_string(),
                    release.published,
                    release.series_opened,
                )
            })
            .collect();
        assert_eq!(
            weighed,
            [
                (
                    "158.0.8127.107".to_owned(),
                    date(2026, 12, 1),
                    date(2026, 12, 1)
                ),
                (
                    "159.0.8154.58".to_owned(),
                    date(2026, 12, 8),
                    date(2026, 12, 8)
                ),
                (
                    "159.0.8154.112".to_owned(),
                    date(2026, 12, 17),
                    date(2026, 12, 8)
                ),
            ]
        );
    }

    /// Verifies: REQ-DEP-276. A listing that says nothing, or something else
    /// than what was asked, is no listing -- never read as "nothing newer"
    /// (decision 0147: never silence). Technique: one input of each fault, each
    /// refused by its kind. Oracle: the faults' definitions.
    #[test]
    fn what_is_no_listing_of_the_channel_asked_for_is_refused_by_its_fault() {
        let stable = |version: &str, milestone: u64, time: i64| {
            ("Stable", "Linux", milestone, time, version.to_owned())
        };
        let refused = |entries: &[(&str, &str, u64, i64, String)]| {
            let entries: Vec<(&str, &str, u64, i64, &str)> = entries
                .iter()
                .map(|(channel, platform, milestone, time, version)| {
                    (*channel, *platform, *milestone, *time, version.as_str())
                })
                .collect();
            read(&listing(&entries), STABLE_LINUX).expect_err("refused")
        };
        // Extended Stable for Linux, as Google answers it: an empty array.
        assert_eq!(
            read(b"[]", STABLE_LINUX),
            Err(Unread::Empty {
                channel: "Stable",
                platform: "Linux"
            })
        );
        assert_eq!(
            refused(&[("Extended", "Windows", 156, 1, "156.0.8078.159".to_owned())]),
            Unread::Another {
                entry: 1,
                channel: "Extended".to_owned(),
                platform: "Windows".to_owned()
            }
        );
        assert!(matches!(
            refused(&[("Stable", "Mac", 159, 1, "159.0.8154.112".to_owned())]),
            Unread::Another { entry: 1, .. }
        ));
        assert!(matches!(
            refused(&[stable("159.0.8154.112", 159, 1), stable("latest", 159, 2)]),
            Unread::Version { entry: 2, .. }
        ));
        assert_eq!(
            refused(&[stable("159.0.8154.112", 158, 1)]),
            Unread::Milestone {
                entry: 1,
                version: "159.0.8154.112".to_owned(),
                milestone: 158
            }
        );
        assert_eq!(
            refused(&[stable("159.0.8154.112", 159, -1)]),
            Unread::Moment {
                entry: 1,
                milliseconds: -1
            }
        );
        assert!(matches!(
            refused(&[stable("159.0.8154.112", 159, i64::MAX)]),
            Unread::Moment { entry: 1, .. }
        ));
        // The same release twice, even written apart, is two moments for
        // one release.
        assert_eq!(
            refused(&[
                stable("159.0.8154.112", 159, 2),
                stable("159.0.8154.112.0", 159, 1)
            ]),
            Unread::Repeated {
                entry: 2,
                version: "159.0.8154.112.0".to_owned()
            }
        );
        let unformed = read(b"{\"version\": \"159\"}", STABLE_LINUX).expect_err("no array");
        assert!(
            matches!(unformed, Unread::Form { line: 1, .. }),
            "{unformed:?}"
        );
        let said = atomos_error::said(&unformed);
        assert!(
            said.starts_with(
                "it is no listing of releases: a value is not what the document holds there"
            ),
            "{said}"
        );
        let large = vec![b' '; MAX_LISTING + 1];
        assert_eq!(
            read(&large, STABLE_LINUX),
            Err(Unread::Large(MAX_LISTING + 1))
        );
        // A missing field is a fault of the form, said by where it is.
        let missing = read(
            b"[{\"channel\": \"Stable\", \"platform\": \"Linux\", \"version\": \"1.0\"}]",
            STABLE_LINUX,
        )
        .expect_err("no milestone");
        assert!(matches!(missing, Unread::Form { .. }), "{missing:?}");
    }

    /// Verifies: REQ-DEP-276. A refusal says which entry and why (CONTRIBUTING
    /// §6). Technique: one of each kind, said. Oracle: the words, by hand.
    #[test]
    fn each_fault_is_said_by_its_entry_and_kind() {
        for (fault, said) in [
            (
                Unread::Large(5),
                "it is 5 bytes, more than a listing of releases is read from",
            ),
            (
                Unread::Empty {
                    channel: "Extended",
                    platform: "Linux",
                },
                "it lists no release of Extended for Linux",
            ),
            (
                Unread::Another {
                    entry: 3,
                    channel: "Beta".to_owned(),
                    platform: "Linux".to_owned(),
                },
                "release 3 is of Beta for Linux, not the one asked for",
            ),
            (
                Unread::Milestone {
                    entry: 1,
                    version: "159.0".to_owned(),
                    milestone: 158,
                },
                "release 1, 159.0, is said to be of milestone 158",
            ),
            (
                Unread::Moment {
                    entry: 2,
                    milliseconds: -1,
                },
                "release 2 came out at no moment a day holds: -1 ms",
            ),
            (
                Unread::Repeated {
                    entry: 4,
                    version: "1.0".to_owned(),
                },
                "release 4, 1.0, is listed before",
            ),
        ] {
            assert_eq!(fault.to_string(), said);
        }
        let unversioned = read(
            &listing(&[("Stable", "Linux", 1, 1, "x")]),
            Asked {
                channel: "Stable",
                platform: "Linux",
            },
        )
        .expect_err("no version");
        assert_eq!(
            unversioned.to_string(),
            "release 1 has no version the intake orders"
        );
        assert!(std::error::Error::source(&unversioned).is_some());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-276. Any bytes end in a listing or its refusal,
        /// never a panic; and a listing read is ordered by version, each
        /// version once, each release's milestone its version's first number.
        /// Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_end_in_a_listing_or_its_refusal(bytes in any::<Vec<u8>>()) {
            if let Ok(read) = read(&bytes, STABLE_LINUX) {
                for pair in read.windows(2) {
                    assert!(pair[0].version < pair[1].version);
                }
            }
        }

        /// Verifies: REQ-DEP-276. Whatever order Google lists releases in, they
        /// are read in the order of their versions, each on its own day.
        /// Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn the_order_read_is_the_versions_whatever_the_order_listed(
            builds in proptest::collection::btree_set(1_u64..10_000, 1..20),
            reversed in any::<bool>(),
        ) {
            let mut entries: Vec<(u64, String)> = builds
                .iter()
                .map(|build| (*build, format!("159.0.8154.{build}")))
                .collect();
            if reversed {
                entries.reverse();
            }
            let written: Vec<(&str, &str, u64, i64, &str)> = entries
                .iter()
                .map(|(build, version)| {
                    let time = i64::try_from(*build).expect("small") * 86_400_000;
                    ("Stable", "Linux", 159, time, version.as_str())
                })
                .collect();
            let read = read(&listing(&written), STABLE_LINUX).expect("a listing");
            let builds_read: Vec<u64> = read.iter().map(|one| one.version.number(3)).collect();
            assert_eq!(builds_read, builds.iter().copied().collect::<Vec<_>>());
            for one in &read {
                let days = i64::try_from(one.version.number(3)).expect("small");
                assert_eq!(
                    one.day(),
                    jiff::civil::date(1970, 1, 1)
                        .checked_add(jiff::Span::new().days(days))
                        .expect("a day")
                );
            }
        }
    }
}
