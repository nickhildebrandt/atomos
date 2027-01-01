// SPDX-License-Identifier: Apache-2.0

//! How far an image's browser is behind its maker's newest security
//! release (roadmap M4.257): one fact of every image that carries a
//! browser, which the software-advisory step says
//! ([decision 0162](../../../docs/decisions/0162-one-software-advisory-step.md)).
//!
//! A browser is the program of an image most exposed to what it does not
//! choose -- every page it opens -- and its maker mends it in releases of
//! one channel: Google, Chromium's, in its Stable channel, about every
//! week, each release with the security fixes of its days. A browser not
//! at its maker's newest is behind by what those releases mend, whatever
//! a feed of advisories has listed yet: Debian's Chromium followed Google's
//! Extended Stable from 2026-11-22, a channel Google offers for Windows and
//! macOS alone, and on 2026-12-22 held 156.0.8078.159 against Stable's
//! 159.0.8154.112 -- three milestones behind, and nothing said so.
//!
//! The fact ([`Lag`]): the browser's version, its maker's newest release
//! of the channel, and -- where it lacks releases -- the first it lacks,
//! the days since that came out and the milestones between. Its level is
//! the one upstream watch's intake rule's own ([`atomos_intake::rule::due`],
//! decision 0300 point 9), never a threshold of the step's: Chromium
//! follows Google's Stable, each release taken a week after it came out,
//! at once where it mends a vulnerability the finding calls urgent
//! ([`crate::finding::Vulnerability::urgent`]) by a source other than its
//! maker -- KEV, NVD, or a numbering authority not Google's (rule 2 as
//! amended 2026-12-30, the owner's D-20261230-0003):
//!
//! - **nothing** where the image holds the newest release;
//! - **a hint** where every release it lacks is one the intake still holds
//!   by its week: the image is as current as the intake keeps it;
//! - **a warning** where the intake had a release it lacks due and the day
//!   passed -- more than seven days behind -- or has one due at once for an
//!   urgent vulnerability of the browser that a source other than its
//!   maker rates so. Weighed by the risk analysis on
//!   the machine, as critical where it is due at once; never an error.
//!
//! The milestones it lacks are a fact beside the level, no threshold of
//! their own: a newer milestone's first release is held a week by the
//! intake as every release is, so an image the intake keeps current is
//! never held back for it (the coordinator's ruling of 2026-12-28, point
//! 1 (b)).
//!
//! The day the fact is of is the day Google's listing was fetched: a
//! report made again from the same feeds says the same.

use atomos_intake::chromiumdash::{self, Asked, Published};
use atomos_intake::rule::{self, Cadence, Finding, Intake, Line};
use atomos_intake::version::{self, Depth, Version};
use jiff::civil::Date;
use serde::Serialize;

use crate::finding::Vulnerability;
use crate::level::Level;
use crate::matching::{Reason, Subject, Unassessed};

/// A browser an image may carry, and where its maker's releases are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Browser {
    /// The project, by its name: `Chromium`.
    pub project: &'static str,
    /// Its maker, by its name: `Google`.
    pub maker: &'static str,
    /// Its maker's own numbering authorities, by the domain NVD's source
    /// names them by: a rating of theirs is the maker's word on its own
    /// release, and takes none at once (the intake's rule 2).
    pub authorities: &'static [&'static str],
    /// The source package an image holds it by: Debian's, or the upstream
    /// an image names it by where atomos built it.
    pub package: &'static str,
    /// The channel and platform of its maker's releases it is held to.
    pub channel: Asked,
}

/// Chromium, held to Google's Stable channel for Linux: the one channel
/// Google releases for the platform atomos builds on, and the one atomos's
/// own build follows (decision 0300 point 9, roadmap M24.24).
pub const CHROMIUM: Browser = Browser {
    project: "Chromium",
    maker: "Google",
    authorities: &["google.com"],
    package: "chromium",
    channel: chromiumdash::STABLE_LINUX,
};

/// Every browser an image may carry. A module that lays another browser
/// adds it here, with the reader of its maker's releases.
pub const BROWSERS: [Browser; 1] = [CHROMIUM];

/// A release, as the fact says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dated {
    /// Its version.
    pub version: String,
    /// Its milestone: its version's first number.
    pub milestone: u64,
    /// The day it came out, in UTC.
    pub day: String,
}

impl Dated {
    fn of(published: &Published) -> Self {
        Self {
            version: published.version.to_string(),
            milestone: published.milestone(),
            day: published.day().to_string(),
        }
    }
}

/// How far an image's browser is behind its maker's newest release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lag {
    /// The browser, by its project's name.
    pub browser: String,
    /// The package the image holds it by, at the version the bill names:
    /// `chromium 156.0.8078.159-1~deb13u1`.
    pub package: String,
    /// The browser's version, as its maker numbers its releases.
    pub version: String,
    /// Its maker's channel it is held to, and the platform:
    /// `Google's Stable for Linux`.
    pub channel: String,
    /// The maker's newest release of the channel.
    pub newest: Dated,
    /// The day the fact is of: the day the listing was fetched.
    pub of: String,
    /// What it lacks, where it lacks anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behind: Option<Behind>,
}

/// What a browser behind its maker lacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Behind {
    /// The first release it lacks: the oldest that came out.
    pub since: Dated,
    /// The days from that release's to the day of the fact.
    pub days: i64,
    /// Whether it may be behind longer: the listing begins after its
    /// version, so the first release it lacks may be older than the
    /// listing's first.
    pub at_least: bool,
    /// How many releases of the listing it lacks.
    pub releases: usize,
    /// How many milestones its own is below the newest's.
    pub milestones: u64,
    /// The day the intake has the first release due that it lacks, by its
    /// rule: the week after it came out, or the day it came out where an
    /// urgent vulnerability of the browser makes it due at once.
    pub due: String,
    /// The urgent vulnerabilities of the browser's package that a source
    /// other than its maker rates so, by identifier: what makes a release
    /// it lacks due at once.
    pub urgent: Vec<String>,
    /// Its level: a hint, or a warning.
    pub level: Level,
}

impl Lag {
    /// Whether a release it lacks is due at once: an urgent vulnerability
    /// of the browser's package stands, rated so by a source other than
    /// its maker.
    #[must_use]
    pub fn urgent(&self) -> bool {
        self.behind
            .as_ref()
            .is_some_and(|behind| !behind.urgent.is_empty())
    }
}

impl Behind {
    /// How far behind, in the one wording the finding and the table share:
    /// the milestones it lacks, where it lacks any, then the days --
    /// `3 milestones and 49 days`, `1 milestone and at least 63 days`,
    /// `1 day`.
    #[must_use]
    pub fn distance(&self) -> String {
        let milestones = match self.milestones {
            0 => String::new(),
            1 => "1 milestone and ".to_owned(),
            more => format!("{more} milestones and "),
        };
        let at_least = if self.at_least { "at least " } else { "" };
        format!("{milestones}{at_least}{}", days(self.days))
    }
}

/// `count` days, as a fact of a browser says them: `1 day`, `49 days`.
#[must_use]
pub fn days(count: i64) -> String {
    if count == 1 {
        "1 day".to_owned()
    } else {
        format!("{count} days")
    }
}

/// Each browser of [`BROWSERS`] `subjects` holds, with the subject it is
/// held by: by its source package, or by its upstream where atomos built
/// it.
#[must_use]
pub fn held(subjects: &[Subject]) -> Vec<(Browser, &Subject)> {
    subjects
        .iter()
        .filter_map(|subject| {
            BROWSERS
                .into_iter()
                .find(|browser| {
                    subject.name == browser.package
                        || subject.upstream.as_deref() == Some(browser.project)
                })
                .map(|browser| (browser, subject))
        })
        .collect()
}

/// The version `subject` holds its browser at, as the maker numbers its
/// releases: a package atomos built names the upstream release itself;
/// Debian's names it as its upstream part, before its revision and after
/// its epoch. None where that is no version the intake orders.
fn upstream(subject: &Subject) -> Option<Version> {
    let written = if subject.upstream.is_some() {
        subject.version.as_str()
    } else {
        atomos_debian::version::read(&subject.version)
            .ok()?
            .upstream
    };
    version::read(written).ok()
}

/// How far `browser`, held by `subject`, is behind the releases `listed`
/// of its maker's channel, on the day `of` -- weighing the releases it
/// lacks by the intake's rule, the vulnerabilities `found` of the image
/// those of its package that make one due at once.
///
/// # Errors
///
/// [`Unassessed`], where the version the image holds is none the maker's
/// releases are ordered by: nothing is said of it, and the scan holds no
/// verdict, as of any package not assessed.
pub fn lag(
    browser: Browser,
    subject: &Subject,
    listed: &[Published],
    found: &[Vulnerability],
    of: Date,
) -> Result<Lag, Unassessed> {
    let held = upstream(subject).ok_or_else(|| Unassessed {
        component: subject.name.clone(),
        reason: Reason::NoVersion,
        why: format!(
            "{} {} is no version {}'s releases of {} are ordered by",
            subject.name, subject.version, browser.maker, browser.project
        ),
    })?;
    let newest = listed.last().ok_or_else(|| Unassessed {
        component: subject.name.clone(),
        reason: Reason::NoFeed,
        why: format!(
            "{}'s listing of {}'s releases lists none",
            browser.maker, browser.project
        ),
    })?;
    let fixes: Vec<&dyn Finding> = found
        .iter()
        .filter(|vulnerability| vulnerability.package.name == subject.name)
        .map(|vulnerability| vulnerability as &dyn Finding)
        .collect();
    let line = Line {
        cadence: Cadence::Major,
        pinned: held.clone(),
        depth: Depth::ONE,
        odd_minors: false,
        ceiling: None,
        authorities: browser
            .authorities
            .iter()
            .map(|&authority| authority.to_owned())
            .collect(),
    };
    let mut urgent: Vec<String> = fixes
        .iter()
        .filter(|finding| {
            finding
                .severe_by()
                .iter()
                .any(|rater| line.independent(rater))
        })
        .map(|finding| finding.id().to_owned())
        .collect();
    urgent.sort();
    urgent.dedup();
    let lacking: Vec<(&Published, rule::Release)> = listed
        .iter()
        .zip(chromiumdash::releases(listed))
        .filter(|(one, _)| one.version > held)
        .collect();
    let behind = lacking
        .iter()
        .min_by_key(|(one, _)| one.at)
        .map(|(since, _)| {
            let verdicts: Vec<Intake> = lacking
                .iter()
                .map(|(_, release)| rule::due(&line, release, &fixes, of))
                .collect();
            let overdue = verdicts.iter().any(|verdict| overdue(verdict, of));
            let due = verdicts
                .iter()
                .filter_map(|verdict| match verdict {
                    Intake::Take { due, .. } => Some(*due),
                    Intake::Hold { until } => Some(*until),
                    Intake::Person(_) | Intake::Ceiling { .. } | Intake::Passed(_) => None,
                })
                .min()
                .unwrap_or_else(|| since.day());
            let milestones = newest.milestone().saturating_sub(held.number(0));
            Behind {
                since: Dated::of(since),
                days: (of - since.day()).get_days().max(0).into(),
                at_least: listed.iter().all(|one| one.version > held),
                releases: lacking.len(),
                milestones,
                due: due.to_string(),
                urgent: urgent.clone(),
                // The milestones are a fact beside the level, never a
                // threshold of their own: a newer milestone's first release
                // is held a week by the intake as every release is (the
                // coordinator's ruling of 2026-12-28, point 1 (b)).
                level: if overdue { Level::Warning } else { Level::Hint },
            }
        });
    Ok(Lag {
        browser: browser.project.to_owned(),
        package: format!("{} {}", subject.name, subject.version),
        version: held.to_string(),
        channel: format!(
            "{}'s {} for {}",
            browser.maker, browser.channel.channel, browser.channel.platform
        ),
        newest: Dated::of(newest),
        of: of.to_string(),
        behind,
    })
}

/// Whether `verdict` leaves the browser overdue on `of`: a person's
/// concern does, the day it is raised and again each day after while it
/// stays open -- never once and then silence (REQ-DEP-15; the
/// coordinator's ruling of 2026-12-24 11:50, decision 2) --, a release of
/// the fast lane does at once, and another one past its day; a hold, a
/// ceiling and a release passed over never do.
fn overdue(verdict: &Intake, of: Date) -> bool {
    match verdict {
        Intake::Take {
            fast_lane: Some(_), ..
        }
        | Intake::Person(_) => true,
        Intake::Take { due, .. } => of > *due,
        Intake::Hold { .. } | Intake::Ceiling { .. } | Intake::Passed(_) => false,
    }
}

/// The day after `day` by `days` days, for the tests' days.
#[cfg(test)]
fn after(day: Date, days: i64) -> Date {
    use jiff::ToSpan as _;
    day.checked_add(days.days()).expect("a day")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use jiff::civil::{Date, date};
    use proptest::prelude::proptest;

    use super::{BROWSERS, CHROMIUM, Lag, after, held, lag, overdue};
    use crate::feeds::kev::Exploited;
    use crate::finding::{Affected, Cvss, Rating, Status, Vulnerability};
    use crate::level::Level;
    use crate::matching::{Reason, Subject};

    /// Google's Stable releases for Linux of 2026-10-29 to 2026-12-17, as
    /// its listing says them (fetched 2026-12-28; no release came out
    /// between 2026-12-17 and that day): version and moment.
    const STABLE: [(&str, i64); 12] = [
        ("156.0.8078.79", 1_793_309_160_079),
        ("157.0.8103.38", 1_793_740_316_227),
        ("157.0.8103.50", 1_794_257_271_287),
        ("157.0.8103.78", 1_794_433_502_774),
        ("158.0.8127.36", 1_794_941_800_005),
        ("158.0.8127.88", 1_795_466_737_426),
        ("158.0.8127.107", 1_796_154_166_722),
        ("159.0.8154.58", 1_796_759_229_111),
        ("159.0.8154.107", 1_797_371_115_040),
        ("159.0.8154.112", 1_797_536_254_705),
        // Two older, so that the listing reaches before every version held.
        ("156.0.8078.73", 1_793_133_836_401),
        ("156.0.8078.47", 1_792_526_230_889),
    ];

    /// The listing of [`STABLE`], read as Google writes it.
    fn listed() -> Vec<atomos_intake::chromiumdash::Published> {
        let written: Vec<String> = STABLE
            .iter()
            .map(|(version, time)| {
                let milestone = version.split('.').next().expect("a milestone");
                format!(
                    "{{\"channel\": \"Stable\", \"platform\": \"Linux\", \"milestone\": \
                     {milestone}, \"time\": {time}, \"version\": \"{version}\"}}"
                )
            })
            .collect();
        atomos_intake::chromiumdash::read(
            format!("[{}]", written.join(",")).as_bytes(),
            atomos_intake::chromiumdash::STABLE_LINUX,
        )
        .expect("the listing")
    }

    /// Debian's source package `chromium` at `version`.
    fn debian(version: &str) -> Subject {
        Subject {
            name: "chromium".to_owned(),
            version: version.to_owned(),
            upstream: None,
            binaries: BTreeSet::from(["chromium".to_owned()]),
            carried_by: BTreeSet::new(),
        }
    }

    /// The lag of Chromium held by `subject` on `of`, with `found`.
    fn of(subject: &Subject, found: &[Vulnerability], of: Date) -> Lag {
        lag(CHROMIUM, subject, &listed(), found, of).expect("assessed")
    }

    /// A vulnerability of the package `package`, listed in CISA's catalogue
    /// where `exploited`.
    fn vulnerability(package: &str, exploited: bool) -> Vulnerability {
        let mut vulnerability = Vulnerability {
            id: "CVE-2026-13223".to_owned(),
            rating: Rating::High,
            status: Status::Fixable,
            fixed: Some("159.0.8154.112-1~deb13u1".to_owned()),
            ..crate::finding::tests::vulnerability()
        };
        vulnerability.package = Affected {
            name: package.to_owned(),
            ..vulnerability.package
        };
        vulnerability.exploited = exploited.then(|| Exploited {
            added: "2026-12-16".to_owned(),
            due: None,
            ransomware: false,
        });
        vulnerability
    }

    /// Verifies: REQ-SCAN-148, REQ-SCAN-149. An image holding Debian's Chromium
    /// of Extended Stable is said behind Google's Stable for Linux, with the
    /// numbers, a warning (the brief; withoutdebian finished.md §2). Technique:
    /// known answer on the recorded state of 2026-12-22. Oracle: Google's
    /// listing read by hand -- 157.0.8103.38, the first Stable release above
    /// 156.0.8078.159, came out 2026-11-03, 49 days before; 159 is three
    /// milestones above 156; nine releases above it.
    #[test]
    fn debian_s_extended_stable_build_is_three_milestones_and_49_days_behind_stable() {
        let lag = of(&debian("156.0.8078.159-1~deb13u1"), &[], date(2026, 12, 22));
        assert_eq!(lag.browser, "Chromium");
        assert_eq!(lag.package, "chromium 156.0.8078.159-1~deb13u1");
        assert_eq!(lag.version, "156.0.8078.159");
        assert_eq!(lag.channel, "Google's Stable for Linux");
        assert_eq!(
            (lag.newest.version.as_str(), lag.newest.day.as_str()),
            ("159.0.8154.112", "2026-12-17")
        );
        assert_eq!(lag.of, "2026-12-22");
        let behind = lag.behind.expect("behind");
        assert_eq!(
            (behind.since.version.as_str(), behind.since.day.as_str()),
            ("157.0.8103.38", "2026-11-03")
        );
        assert_eq!(
            (
                behind.days,
                behind.at_least,
                behind.releases,
                behind.milestones
            ),
            (49, false, 9, 3)
        );
        assert_eq!(behind.due, "2026-11-10");
        assert_eq!(behind.level, Level::Warning);
        assert_eq!(behind.urgent, Vec::<String>::new());
    }

    /// Verifies: REQ-SCAN-148. An image at its maker's newest release is said
    /// so, and lacks nothing (the brief: "a Stable build within a day yielding
    /// nothing"). Technique: boundary -- the day the release came out and the
    /// day after. Oracle: the listing's newest.
    #[test]
    fn a_stable_build_of_the_newest_release_is_behind_by_nothing() {
        for day in [date(2026, 12, 17), date(2026, 12, 18)] {
            let lag = of(&debian("159.0.8154.112-1"), &[], day);
            assert_eq!(lag.newest.version, "159.0.8154.112");
            assert_eq!(lag.behind, None, "{day}");
        }
        // A newer build than the listing's newest -- one built the hour
        // Google released it, the listing fetched before -- lacks nothing.
        assert_eq!(
            of(&debian("159.0.8154.120-1"), &[], date(2026, 12, 18)).behind,
            None
        );
    }

    /// Verifies: REQ-SCAN-149. The level is the intake's own -- a release is
    /// taken seven days after it came out (`rule::due`, `RELEASE_HOLD`): a hint
    /// while the intake holds every release lacked, a warning once the day it
    /// had one due has passed, "above 7 days" (the brief). Technique: boundary
    /// -- days 0, 7 and 8 after 159.0.8154.112 of 2026-12-17. Oracle: the
    /// rule's week, counted by hand.
    #[test]
    fn a_release_within_its_week_is_a_hint_and_a_day_past_it_a_warning() {
        let held = debian("159.0.8154.107-1");
        let level = |days| {
            let lag = of(&held, &[], after(date(2026, 12, 17), days));
            let behind = lag.behind.expect("behind");
            assert_eq!(behind.due, "2026-12-24");
            assert_eq!((behind.releases, behind.milestones), (1, 0));
            (behind.days, behind.level)
        };
        assert_eq!(level(0), (0, Level::Hint));
        assert_eq!(level(7), (7, Level::Hint));
        assert_eq!(level(8), (8, Level::Warning));
    }

    /// Verifies: REQ-SCAN-149. A milestone lacked is a fact, and the intake's
    /// week decides its level as it decides every release's: a newer
    /// milestone's first release is a hint while the intake holds it, a
    /// warning the day after it was due (the coordinator's ruling of
    /// 2026-12-28, point 1 (b)). Technique: boundary -- the day 159's first
    /// Stable release came out, the seventh day after and the eighth,
    /// against the newest of 158. Oracle: specification, the listing's days
    /// and the intake's week.
    #[test]
    fn a_milestone_lacked_is_held_to_the_intake_s_week_as_every_release_is() {
        let listed: Vec<_> = listed()
            .into_iter()
            .filter(|one| one.version.to_string() != "159.0.8154.107")
            .filter(|one| one.version.to_string() != "159.0.8154.112")
            .collect();
        for (days, level) in [(0, Level::Hint), (7, Level::Hint), (8, Level::Warning)] {
            let lag = lag(
                CHROMIUM,
                &debian("158.0.8127.107-1"),
                &listed,
                &[],
                after(date(2026, 12, 8), days),
            )
            .expect("assessed");
            let behind = lag.behind.expect("behind");
            assert_eq!(
                (
                    behind.days,
                    behind.milestones,
                    behind.due.as_str(),
                    behind.level
                ),
                (days, 1, "2026-12-15", level)
            );
        }
    }

    /// Verifies: REQ-SCAN-149. The error level is the finding's one predicate,
    /// never a threshold of the step's (the brief; Q-479 as decision 0162
    /// levels an urgent finding: a warning on every machine): a release lacked
    /// is due the day it came out for an urgent vulnerability of the browser's
    /// own package that a source other than its maker rates so -- one of
    /// another package, and one Google's own numbering authority alone
    /// scores critical, change nothing (rule 2 as amended 2026-12-30).
    /// Technique: partition -- KEV-listed of the browser, scored 9.6 by NVD,
    /// of another package, not listed, scored 9.6 by Google alone. Oracle:
    /// `rule::due`'s fast lane.
    #[test]
    fn an_urgent_vulnerability_of_the_browser_makes_what_it_lacks_due_at_once() {
        let held = debian("159.0.8154.107-1");
        let day = date(2026, 12, 17);
        let scored = |source: &str, primary| {
            let mut found = vulnerability("chromium", false);
            found.cvss = Some(Cvss {
                version: "3.1".to_owned(),
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H".to_owned(),
                score: 96,
                source: source.to_owned(),
                primary,
            });
            found
        };
        for fixed in [
            vulnerability("chromium", true),
            scored("nvd.nist.gov", true),
        ] {
            let urgent = of(&held, &[fixed], day);
            assert!(urgent.urgent());
            let behind = urgent.behind.expect("behind");
            assert_eq!(behind.urgent, ["CVE-2026-13223"]);
            assert_eq!(
                (behind.due.as_str(), behind.level),
                ("2026-12-17", Level::Warning)
            );
        }
        let google = scored("google.com", false);
        assert!(google.urgent());
        for other in [
            vulnerability("openssh", true),
            vulnerability("chromium", false),
            google,
        ] {
            let lag = of(&held, &[other], day);
            assert!(!lag.urgent());
            assert_eq!(lag.behind.expect("behind").level, Level::Hint);
        }
    }

    /// Verifies: REQ-SCAN-148. A listing that begins after the version held
    /// says the image behind for at least as long as it reaches back, never for
    /// less as if exactly. Technique: boundary -- the version just below the
    /// listing's oldest. Oracle: the listing's first day.
    #[test]
    fn a_browser_older_than_the_listing_is_behind_at_least_its_first_day() {
        let lag = of(&debian("1:120.0.6099.0-1"), &[], date(2026, 12, 22));
        let behind = lag.behind.expect("behind");
        assert_eq!(lag.version, "120.0.6099.0");
        assert_eq!(
            (behind.since.version.as_str(), behind.since.day.as_str()),
            ("156.0.8078.47", "2026-10-20")
        );
        assert_eq!(
            (behind.days, behind.at_least, behind.milestones),
            (63, true, 39)
        );
    }

    /// Verifies: REQ-SCAN-148. Every browser an image carries is held to its
    /// maker (the brief), Debian's package and atomos's own build of Chromium
    /// alike; anything else is no browser. Technique: partition by how a
    /// subject names it. Oracle: [`BROWSERS`].
    #[test]
    fn a_browser_atomos_built_is_held_by_its_upstream_and_its_release() {
        let built = Subject {
            name: "chromium".to_owned(),
            version: "159.0.8154.112".to_owned(),
            upstream: Some("Chromium".to_owned()),
            binaries: BTreeSet::new(),
            carried_by: BTreeSet::new(),
        };
        let other = Subject {
            name: "openssh".to_owned(),
            ..debian("1:9.2p1-2")
        };
        let subjects = [other, debian("156.0.8078.159-1~deb13u1"), built.clone()];
        let found: Vec<(&str, &str)> = held(&subjects)
            .into_iter()
            .map(|(browser, subject)| (browser.project, subject.version.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("Chromium", "156.0.8078.159-1~deb13u1"),
                ("Chromium", "159.0.8154.112")
            ]
        );
        assert_eq!(of(&built, &[], date(2026, 12, 18)).behind, None);
        assert_eq!(BROWSERS, [CHROMIUM]);
    }

    /// Verifies: REQ-SCAN-148. What cannot be held to its maker is said not
    /// assessed, never as current (decision 0075: one rule for every package).
    /// Technique: one of each fault. Oracle: the reasons.
    #[test]
    fn a_version_that_orders_nowhere_or_an_empty_listing_is_not_assessed() {
        let unordered = lag(
            CHROMIUM,
            &debian("latest-1"),
            &listed(),
            &[],
            date(2026, 12, 22),
        )
        .expect_err("no version");
        assert_eq!(unordered.reason, Reason::NoVersion);
        assert_eq!(
            unordered.why,
            "chromium latest-1 is no version Google's releases of Chromium are ordered by"
        );
        let undebian = lag(CHROMIUM, &debian(""), &listed(), &[], date(2026, 12, 22))
            .expect_err("no Debian version");
        assert_eq!(undebian.reason, Reason::NoVersion);
        let unlisted = lag(
            CHROMIUM,
            &debian("159.0.8154.112-1"),
            &[],
            &[],
            date(2026, 12, 22),
        )
        .expect_err("nothing listed");
        assert_eq!(unlisted.reason, Reason::NoFeed);
        assert_eq!(unlisted.component, "chromium");
    }

    /// Verifies: REQ-SCAN-148, REQ-SCAN-149. Every verdict of the intake's rule
    /// is weighed as it says (decision 0300 point 9): a severe fix in a
    /// development release alone is a person's, with an alarm -- a warning. A
    /// Stable listing has none today; the rule's verdicts are the step's all
    /// the same. Technique: state coverage of `rule::due`'s verdicts. Oracle: the
    /// rule's definition.
    #[test]
    fn a_release_the_rule_puts_to_a_person_is_a_warning_and_no_day_is_fewer_than_none() {
        let held = debian("159.0.8154.112-1");
        let development = |version: &str| atomos_intake::chromiumdash::Published {
            version: atomos_intake::version::read(version).expect("a version"),
            at: jiff::Timestamp::from_second(1_797_600_000).expect("a moment"),
        };
        let mut with_a_beta = listed();
        with_a_beta.push(development("160.0.8200.1-beta"));
        let person = lag(
            CHROMIUM,
            &held,
            &with_a_beta,
            &[vulnerability("chromium", true)],
            date(2026, 12, 18),
        )
        .expect("assessed")
        .behind
        .expect("behind");
        assert_eq!(
            (person.level, person.due.as_str()),
            (Level::Warning, "2026-12-18")
        );
        // A release the listing says came out after the day of the fact --
        // a publisher's clock ahead of this machine's -- is behind by no
        // day, never by fewer than none.
        let ahead = of(&debian("159.0.8154.107-1"), &[], date(2026, 12, 16));
        assert_eq!(ahead.behind.expect("behind").days, 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SCAN-148, REQ-SCAN-149. A later day never says the
        /// image less behind -- its days never fewer, its level never lower --
        /// and an image of a newer build never more behind on one day.
        /// Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn later_is_never_less_behind_and_newer_never_more(
            build in 0_u64..200,
            days in 0_i64..60,
            more in 0_i64..60,
        ) {
            let held = debian(&format!("159.0.8154.{build}-1"));
            let first = after(date(2026, 12, 17), days);
            let earlier = of(&held, &[], first);
            let later = of(&held, &[], after(first, more));
            match (earlier.behind, later.behind) {
                (Some(earlier), Some(later)) => {
                    assert!(later.days >= earlier.days);
                    assert!(later.level >= earlier.level);
                }
                (None, None) => {}
                (earlier, later) => panic!("{earlier:?} then {later:?}"),
            }
            let newer = of(&debian(&format!("159.0.8154.{}-1", build + 1)), &[], first);
            let older = of(&held, &[], first);
            match (older.behind, newer.behind) {
                (Some(older), Some(newer)) => {
                    assert!(newer.releases <= older.releases);
                    assert!(newer.level <= older.level);
                }
                (Some(_) | None, None) => {}
                (None, Some(newer)) => panic!("newer behind, older not: {newer:?}"),
            }
        }

        /// Verifies: REQ-SCAN-148. Whatever the version held -- an older
        /// milestone, Extended Stable's builds above a milestone's last
        /// Stable release, a newer milestone than Google's newest -- the
        /// releases it lacks are those listed above it in the order of their
        /// numbers, and the milestones it lacks the newest's first number
        /// less its own. Technique: property. Oracle: specification, the
        /// versions compared number by number.
        #[test]
        fn what_a_version_lacks_is_counted_by_its_numbers_across_milestones(
            major in 150_u64..=161,
            build in 7_000_u64..9_000,
            patch in 0_u64..300,
        ) {
            let numbers = |text: &str| -> Vec<u64> {
                text.split('.').map(|number| number.parse().expect("a number")).collect()
            };
            let held = vec![major, 0, build, patch];
            let above = STABLE
                .iter()
                .filter(|(version, _)| numbers(version) > held)
                .count();
            let lag = of(&debian(&format!("{major}.0.{build}.{patch}-1")), &[], date(2026, 12, 22));
            match lag.behind {
                Some(behind) => {
                    assert_eq!(behind.releases, above);
                    assert_eq!(behind.milestones, 159_u64.saturating_sub(major));
                }
                None => assert_eq!(above, 0),
            }
        }
    }

    /// Verifies: REQ-DEP-15. A person's concern -- a severe fix above the
    /// ceiling among them -- leaves the browser overdue the day it is
    /// raised and each day after while it stays open, never once and then
    /// silence; a hold, a ceiling and a release passed over never do, a
    /// fast lane's release at once, and another past its day (the
    /// coordinator's ruling of 2026-12-24 11:50, decision 2). Technique:
    /// partition of the verdicts, boundary values of the days. Oracle: the
    /// ruling.
    #[test]
    fn a_person_s_concern_is_overdue_each_day_it_stays_open_and_nothing_held_is() {
        use atomos_intake::rule::{Concern, Intake, Passed, Rater, Refusal};
        let raised = date(2026, 12, 24);
        let days = [raised, after(raised, 1), after(raised, 30)];
        let ceiling = atomos_intake::version::read("6.18").expect("a version");
        for concern in [
            Concern::Refused(Refusal::KeyChanged),
            Concern::Unreleased,
            Concern::AboveCeiling {
                ceiling: ceiling.clone(),
            },
        ] {
            let person = Intake::Person(concern);
            for today in days {
                assert!(overdue(&person, today), "{person} on {today}");
            }
        }
        for quiet in [
            Intake::Passed(Passed::NotNewer),
            Intake::Hold { until: raised },
            Intake::Ceiling { ceiling },
        ] {
            for today in days {
                assert!(!overdue(&quiet, today), "{quiet} on {today}");
            }
        }
        let fast = Intake::Take {
            due: after(raised, 30),
            fast_lane: Some(Rater::Kev),
        };
        let taken = Intake::Take {
            due: after(raised, 1),
            fast_lane: None,
        };
        assert!(overdue(&fast, raised));
        assert!(!overdue(&taken, raised));
        assert!(!overdue(&taken, after(raised, 1)));
        assert!(overdue(&taken, after(raised, 2)));
    }
}
