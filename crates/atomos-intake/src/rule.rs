// SPDX-License-Identifier: Apache-2.0

//! The intake rule: what becomes of an upstream's release for the line
//! that follows it -- taken, held until a day, held by a ceiling, put to a
//! person, or passed over -- as one pure function of the line, the release,
//! how its signature was verified, the advisories it fixes and the day
//! (roadmap M24.9; the owner, 2026-12-23 02:06 to 04:09; the debianexit
//! review's correction H2: **a fix never waits for a person because of how
//! upstream numbers its releases**).
//!
//! Each line has its project's cadence class ([`Cadence`]), how its fixes
//! ship. The rules, in the order they are asked (numbered as the owner's
//! rules are):
//!
//! - **Rule 6.** A release whose signature the one verifier refused -- a
//!   changed signing key, no signature, a file changed under a version
//!   already published -- is a person's, with an alarm
//!   ([`Concern::Refused`]), whatever else holds ([`intake`]).
//! - **No update.** A release no newer than the pinned one is passed over
//!   ([`Intake::Passed`]).
//! - **Rule 5.** A release of a development series -- a pre-release,
//!   `GLib`'s and GTK's odd minors -- is passed over; where it alone fixes
//!   a severe advisory, the hole has no release, and that is the owner's
//!   to decide each time, nothing switched off by itself
//!   ([`Concern::Unreleased`]; D-20261223-0556-4).
//! - **The ceiling.** A release of a series above the line's ceiling --
//!   the kernel's above `OpenZFS`'s `Linux-Maximum` -- waits for the
//!   ceiling ([`Intake::Ceiling`]); one that fixes a severe advisory there
//!   is a person's, with an alarm raised again each day it stays open
//!   ([`Concern::AboveCeiling`], [`Intake::alarmed`]): never held silently,
//!   and never taken by itself where it would break the machines' storage
//!   (the coordinator's ruling of 2026-12-24 11:50 on the review of the
//!   onewatch block, decision 2).
//! - **Rule 2.** A release that fixes a severe advisory is taken at once,
//!   with the emergency profile, whatever its kind and the line's class.
//!   Severe is no word of this crate's: it is the finding's own predicate
//!   ([`Finding::urgent`], atomos-scan's `Vulnerability::urgent`: KEV,
//!   CVSS 9 or more, exploited, an embargo lifted). An ordinary advisory
//!   bypasses nothing: the kernel's CNA gives nearly every point release
//!   CVEs, which would make every one an emergency.
//! - **Rules 1, 3 and 4.** Every other release is taken [`RELEASE_HOLD`]
//!   days after it came out: one of the line's own series, and a newer
//!   series where the project ships its fixes there (`series`, `major`).
//!   Where the project maintains its series (`point`), a newer series is
//!   taken no sooner than [`SERIES_HOLD`] days after it opened besides --
//!   the hold that kept xz 5.6.0 out (released 2024-02-24, its backdoor
//!   found 2024-03-29).
//!
//! The rule is monotone in time -- a release taken on one day is taken on
//! every day after -- and a bypass never delays: an emergency's due day is
//! never after the day it is asked on.

use std::fmt;

use jiff::ToSpan;
use jiff::civil::Date;

use crate::version::{Depth, Version};

/// Days a release is held after it came out before it is taken (rule 1):
/// the week in which a regression in a release is found and its point
/// release follows.
pub const RELEASE_HOLD: i64 = 7;

/// Days a new series of a `point` project is held after it opened (rule
/// 3): eight weeks.
pub const SERIES_HOLD: i64 = 56;

/// How a project ships its fixes: its cadence class (roadmap M24.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cadence {
    /// In point releases of maintained series: the kernel's longterm
    /// lines, `OpenSSL`'s LTS, `GLib` and GTK, systemd's stable branch,
    /// glibc's release branch.
    Point,
    /// Only in the next minor release of its one series: curl, `OpenSSH`,
    /// Unbound, `PipeWire`, Rust.
    Series,
    /// Only in the newest major release: Chromium's Stable channel.
    Major,
}

impl Cadence {
    /// Every class.
    pub const ALL: [Self; 3] = [Self::Point, Self::Series, Self::Major];

    /// The word a recipe writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Point => "point",
            Self::Series => "series",
            Self::Major => "major",
        }
    }
}

/// A word that is no cadence class.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no cadence class: point, series or major")]
pub struct Uncadenced(pub String);

impl std::str::FromStr for Cadence {
    type Err = Uncadenced;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|cadence| cadence.word() == word)
            .ok_or_else(|| Uncadenced(word.to_owned()))
    }
}

/// A line: what atomos builds of an upstream, and how its releases are
/// taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// How the project ships its fixes.
    pub cadence: Cadence,
    /// The version the line is pinned to now.
    pub pinned: Version,
    /// How many of a version's numbers name its series.
    pub depth: Depth,
    /// Whether the project numbers its development series by an odd
    /// second number (`GLib`, GTK).
    pub odd_minors: bool,
    /// The newest series the line may take, where another's metadata
    /// bounds it: the kernel's, by `OpenZFS`'s `Linux-Maximum`.
    pub ceiling: Option<Version>,
}

/// A release of the line's upstream, as its source says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Its version.
    pub version: Version,
    /// The day it came out.
    pub published: Date,
    /// The day its series' first release came out.
    pub series_opened: Date,
}

/// An advisory a release fixes, for the code the line builds.
pub trait Finding {
    /// Its identifier: a CVE, a GHSA, an advisory of the project's.
    fn id(&self) -> &str;

    /// Whether it is severe: the one predicate of a severe vulnerability,
    /// the finding's own (atomos-scan's `Vulnerability::urgent`).
    fn urgent(&self) -> bool;
}

/// How the one verifier (`verify(source, pin)`, roadmap M24.2) took the
/// release's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Its signature held under the pinned key, or its digest the
    /// published one.
    Verified,
    /// Refused, by why.
    Refused(Refusal),
}

/// Why the verifier refused a release's source: each a person's, with an
/// alarm (rule 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Signed by another key than the pinned one.
    KeyChanged,
    /// Not signed where the project signs.
    Unsigned,
    /// A file changed under a version already published.
    Altered,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::KeyChanged => "signed by another key than the one pinned",
            Self::Unsigned => "not signed, where its project signs",
            Self::Altered => "a file changed under a version already published",
        })
    }
}

/// What becomes of a release for a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intake {
    /// No update of the line.
    Passed(Passed),
    /// Taken: built, tested and released with `profile`, due since `due`.
    Take {
        /// How it is built and rolled out.
        profile: Profile,
        /// The day it became due.
        due: Date,
    },
    /// Held until a day, then taken.
    Hold {
        /// The day it is taken.
        until: Date,
    },
    /// Held while its series is above the line's ceiling.
    Ceiling {
        /// The newest version the ceiling allows.
        ceiling: Version,
    },
    /// A person's to decide, with an alarm.
    Person(Concern),
}

/// Why a release is no update of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    /// It is no newer than the version pinned.
    NotNewer,
    /// It is of a development series.
    Development,
}

/// How a release taken is built and rolled out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// The normal: held, then rolled out in waves.
    Normal,
    /// At once: a severe advisory fixed.
    Emergency,
}

/// What a person is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Concern {
    /// The verifier refused its source.
    Refused(Refusal),
    /// It fixes a severe advisory in a development release alone, no
    /// release of the project's.
    Unreleased,
    /// It fixes a severe advisory in a series above the line's ceiling:
    /// taken, it would break what the ceiling guards (the kernel above
    /// `OpenZFS`'s `Linux-Maximum`, the machines' storage); held, the hole
    /// would stay open unseen. Neither is done by itself: the alarm is
    /// raised again each day until a person decides ([`Intake::alarmed`]).
    AboveCeiling {
        /// The newest version the ceiling allows.
        ceiling: Version,
    },
}

impl fmt::Display for Intake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passed(Passed::NotNewer) => formatter.write_str("passed over: no newer"),
            Self::Passed(Passed::Development) => {
                formatter.write_str("passed over: a development release")
            }
            Self::Take {
                profile: Profile::Normal,
                due,
            } => write!(formatter, "taken, due since {due}"),
            Self::Take {
                profile: Profile::Emergency,
                due,
            } => write!(
                formatter,
                "taken at once, a severe advisory fixed, due since {due}"
            ),
            Self::Hold { until } => write!(formatter, "held until {until}"),
            Self::Ceiling { ceiling } => {
                write!(formatter, "held above the line's ceiling, {ceiling}")
            }
            Self::Person(Concern::Refused(refusal)) => {
                write!(formatter, "a person's, with an alarm: {refusal}")
            }
            Self::Person(Concern::Unreleased) => formatter.write_str(
                "a person's, with an alarm: a severe advisory fixed in a development release alone",
            ),
            Self::Person(Concern::AboveCeiling { ceiling }) => write!(
                formatter,
                "a person's, with an alarm raised again each day: a severe advisory fixed above \
                 the line's ceiling, {ceiling}"
            ),
        }
    }
}

impl Intake {
    /// Whether the verdict, an item first raised on `raised`, sounds an
    /// alarm on `today`: a person's concern does, that day and again each
    /// day after it while it stays open -- never once and then silence --
    /// and nothing else does.
    #[must_use]
    pub fn alarmed(&self, raised: Date, today: Date) -> bool {
        matches!(self, Self::Person(_)) && today >= raised
    }
}

/// What becomes of `release` for `line` on `today`, given how the
/// verifier took its source and the advisories it fixes: rule 6, then
/// [`due`].
#[must_use]
pub fn intake(
    line: &Line,
    release: &Release,
    provenance: Provenance,
    fixes: &[&dyn Finding],
    today: Date,
) -> Intake {
    match provenance {
        Provenance::Refused(refusal) => Intake::Person(Concern::Refused(refusal)),
        Provenance::Verified => due(line, release, fixes, today),
    }
}

/// When `release` is due for `line`, as of `today`, given the advisories
/// it fixes: rules 0 to 5, the timing alone -- for whoever asks only when
/// a release must be taken by, whose source the verifier takes where it is
/// fetched (the toolchain's pin, which rustup and the image programs'
/// build fetch from the Rust project's signed manifest).
#[must_use]
pub fn due(line: &Line, release: &Release, fixes: &[&dyn Finding], today: Date) -> Intake {
    if release.version <= line.pinned {
        return Intake::Passed(Passed::NotNewer);
    }
    let severe = fixes.iter().any(|finding| finding.urgent());
    if release.version.is_development(line.odd_minors) {
        // A severe hole fixed in no release but a development one is the
        // owner's to decide, each time (D-20261223-0556-4); nothing is
        // taken or switched off by itself.
        return if severe {
            Intake::Person(Concern::Unreleased)
        } else {
            Intake::Passed(Passed::Development)
        };
    }
    let series = release.version.series(line.depth);
    if let Some(ceiling) = &line.ceiling
        && series > ceiling.series(line.depth)
    {
        return if severe {
            Intake::Person(Concern::AboveCeiling {
                ceiling: ceiling.clone(),
            })
        } else {
            Intake::Ceiling {
                ceiling: ceiling.clone(),
            }
        };
    }
    if severe {
        return Intake::Take {
            profile: Profile::Emergency,
            due: release.published.min(today),
        };
    }
    let new_series = series != line.pinned.series(line.depth);
    // Every release waits its own week; a `point` line's new series waits
    // its eight weeks besides, whichever ends later.
    let own = after(release.published, RELEASE_HOLD);
    let due = if line.cadence == Cadence::Point && new_series {
        own.max(after(release.series_opened, SERIES_HOLD))
    } else {
        own
    };
    if today >= due {
        Intake::Take {
            profile: Profile::Normal,
            due,
        }
    } else {
        Intake::Hold { until: due }
    }
}

/// `days` days after `day`; the last day there is where that is past it.
fn after(day: Date, days: i64) -> Date {
    day.checked_add(days.days()).unwrap_or(Date::MAX)
}

#[cfg(test)]
mod tests {
    use jiff::civil::{Date, date};
    use proptest::prelude::*;

    use super::{
        Cadence, Concern, Finding, Intake, Line, Passed, Profile, Provenance, Refusal, Release,
        Uncadenced, after, due, intake,
    };
    use crate::version::{Depth, Version};

    /// An advisory of a test's.
    #[derive(Debug, Clone)]
    struct Advisory {
        id: &'static str,
        urgent: bool,
    }

    impl Finding for Advisory {
        fn id(&self) -> &str {
            self.id
        }

        fn urgent(&self) -> bool {
            self.urgent
        }
    }

    const SEVERE: Advisory = Advisory {
        id: "CVE-2026-0001",
        urgent: true,
    };
    const ORDINARY: Advisory = Advisory {
        id: "CVE-2026-0002",
        urgent: false,
    };

    fn version(text: &str) -> Version {
        crate::version::read(text).expect(text)
    }

    fn line(cadence: Cadence, pinned: &str, depth: Depth) -> Line {
        Line {
            cadence,
            pinned: version(pinned),
            depth,
            odd_minors: false,
            ceiling: None,
        }
    }

    fn release(text: &str, published: Date, series_opened: Date) -> Release {
        Release {
            version: version(text),
            published,
            series_opened,
        }
    }

    /// Verifies: REQ-DEP-17. The cadence classes are the recipe's three words
    /// (roadmap M24.2). Technique: partition. Oracle: the words.
    #[test]
    fn each_cadence_class_is_read_by_its_word_alone() {
        for cadence in Cadence::ALL {
            assert_eq!(cadence.word().parse::<Cadence>(), Ok(cadence));
        }
        assert_eq!(
            "sometimes".parse::<Cadence>(),
            Err(Uncadenced("sometimes".to_owned()))
        );
        assert_eq!(
            atomos_error::said(&Uncadenced("x".to_owned())),
            "\"x\" is no cadence class: point, series or major"
        );
    }

    /// Verifies: REQ-DEP-17. Rule 1 -- a release of the line's own series is taken
    /// seven days after it came out, not one day sooner. Technique:
    /// boundary values at 6, 7 and 8 days. Oracle: roadmap M24.9's rule.
    #[test]
    fn a_point_release_is_held_seven_days_then_taken() {
        let kernel = line(Cadence::Point, "6.12.41", Depth::TWO);
        let published = date(2026, 1, 10);
        let point = release("6.12.42", published, date(2024, 11, 17));
        let none: [&dyn Finding; 0] = [];
        let seventh = date(2026, 1, 17);
        assert_eq!(
            due(&kernel, &point, &none, date(2026, 1, 16)),
            Intake::Hold { until: seventh }
        );
        assert_eq!(
            due(&kernel, &point, &none, seventh),
            Intake::Take {
                profile: Profile::Normal,
                due: seventh
            }
        );
        assert_eq!(
            due(&kernel, &point, &none, date(2026, 1, 18)),
            Intake::Take {
                profile: Profile::Normal,
                due: seventh
            }
        );
    }

    /// Verifies: REQ-DEP-17. Rule 3 for `point` lines -- a new series is taken
    /// fifty-six days after it opened; for `series` and `major` lines the
    /// next series is the normal update, seven days after its release.
    /// Technique: boundary values at 55 and 56 days; partition by class.
    /// Oracle: roadmap M24.9's rules 3 and 4.
    #[test]
    fn a_new_series_waits_eight_weeks_only_where_series_are_maintained() {
        let opened = date(2026, 1, 1);
        let fifty_sixth = date(2026, 2, 26);
        let none: [&dyn Finding; 0] = [];
        let kernel = line(Cadence::Point, "6.12.122", Depth::TWO);
        let longterm = release("6.18.3", date(2026, 1, 20), opened);
        assert_eq!(
            due(&kernel, &longterm, &none, date(2026, 2, 25)),
            Intake::Hold { until: fifty_sixth }
        );
        assert_eq!(
            due(&kernel, &longterm, &none, fifty_sixth),
            Intake::Take {
                profile: Profile::Normal,
                due: fifty_sixth
            }
        );
        // A release of a series opened long ago waits its own week too.
        let late = release("6.18.40", date(2026, 6, 1), opened);
        assert_eq!(
            due(&kernel, &late, &none, date(2026, 6, 7)),
            Intake::Hold {
                until: date(2026, 6, 8)
            }
        );
        let curl = line(Cadence::Series, "8.17.0", Depth::TWO);
        let minor = release("8.18.0", opened, opened);
        assert_eq!(
            due(&curl, &minor, &none, date(2026, 1, 8)),
            Intake::Take {
                profile: Profile::Normal,
                due: date(2026, 1, 8)
            }
        );
        let chromium = line(Cadence::Major, "158.0.8127.107", Depth::ONE);
        let stable = release("159.0.8154.58", opened, opened);
        assert_eq!(
            due(&chromium, &stable, &none, date(2026, 1, 7)),
            Intake::Hold {
                until: date(2026, 1, 8)
            }
        );
    }

    /// Verifies: REQ-DEP-16. Rule 2 -- a severe advisory fixed bypasses every hold
    /// at once, with the emergency profile; an ordinary one bypasses
    /// nothing. Technique: partition by severity and class. Oracle:
    /// roadmap M24.9's rule 2.
    #[test]
    fn a_severe_fix_is_taken_at_once_and_an_ordinary_one_waits() {
        let opened = date(2026, 1, 1);
        let kernel = line(Cadence::Point, "6.12.122", Depth::TWO);
        let longterm = release("6.18.3", opened, opened);
        assert_eq!(
            due(&kernel, &longterm, &[&SEVERE], opened),
            Intake::Take {
                profile: Profile::Emergency,
                due: opened
            }
        );
        assert_eq!(
            due(&kernel, &longterm, &[&ORDINARY], opened),
            Intake::Hold {
                until: date(2026, 2, 26)
            }
        );
        // Published after the day asked, by a clock ahead of ours: due on
        // the day asked, never after.
        let early = release("6.12.123", date(2026, 1, 2), opened);
        assert_eq!(
            due(&kernel, &early, &[&ORDINARY, &SEVERE], opened),
            Intake::Take {
                profile: Profile::Emergency,
                due: opened
            }
        );
    }

    /// Verifies: REQ-DEP-14. A release no newer than the pin and a development
    /// release are no update (rule 5). Technique: partition. Oracle: the
    /// rule.
    #[test]
    fn what_is_no_newer_or_a_development_release_is_passed_over() {
        let day = date(2026, 1, 1);
        let gtk = Line {
            odd_minors: true,
            ..line(Cadence::Point, "4.24.2", Depth::TWO)
        };
        for (text, passed) in [
            ("4.24.2", Passed::NotNewer),
            ("4.24.1", Passed::NotNewer),
            ("4.25.1", Passed::Development),
            ("4.26.0-rc1", Passed::Development),
        ] {
            assert_eq!(
                due(&gtk, &release(text, day, day), &[&ORDINARY], day),
                Intake::Passed(passed),
                "{text}"
            );
        }
        // A severe hole fixed in a development release alone is the
        // owner's; one no newer than the pin is fixed already.
        for (text, said) in [
            ("4.24.2", Intake::Passed(Passed::NotNewer)),
            ("4.25.1", Intake::Person(Concern::Unreleased)),
            ("4.26.0-rc1", Intake::Person(Concern::Unreleased)),
        ] {
            assert_eq!(
                due(&gtk, &release(text, day, day), &[&SEVERE], day),
                said,
                "{text}"
            );
        }
    }

    /// Verifies: REQ-DEP-15. The kernel's series gate -- a series above the
    /// ceiling waits for it, a severe fix there is a person's (roadmap
    /// M24.9; the owner, 2026-12-23 ~06:00). Technique: boundary at the
    /// ceiling's series. Oracle: the rule.
    #[test]
    fn a_series_above_the_ceiling_waits_and_a_severe_fix_there_is_a_person_s() {
        let opened = date(2026, 1, 1);
        let kernel = Line {
            ceiling: Some(version("6.18")),
            ..line(Cadence::Point, "6.12.122", Depth::TWO)
        };
        let above = release("7.3.10", opened, opened);
        assert_eq!(
            due(&kernel, &above, &[&ORDINARY], date(2027, 1, 1)),
            Intake::Ceiling {
                ceiling: version("6.18")
            }
        );
        assert_eq!(
            due(&kernel, &above, &[&SEVERE], opened),
            Intake::Person(Concern::AboveCeiling {
                ceiling: version("6.18")
            })
        );
        let at = release("6.18.70", opened, opened);
        assert_eq!(
            due(&kernel, &at, &[&SEVERE], opened),
            Intake::Take {
                profile: Profile::Emergency,
                due: opened
            }
        );
    }

    /// Verifies: REQ-DEP-13. Rule 6 -- a refused signature is a person's, with an
    /// alarm, before anything else is asked. Technique: partition by
    /// refusal. Oracle: the rule.
    #[test]
    fn a_refused_source_is_a_person_s_whatever_else_holds() {
        let day = date(2026, 1, 1);
        let openssl = line(Cadence::Point, "3.5.10", Depth::TWO);
        for refusal in [Refusal::KeyChanged, Refusal::Unsigned, Refusal::Altered] {
            for text in ["3.5.10", "3.5.11"] {
                let said = intake(
                    &openssl,
                    &release(text, day, day),
                    Provenance::Refused(refusal),
                    &[&SEVERE],
                    day,
                );
                assert_eq!(said, Intake::Person(Concern::Refused(refusal)));
                assert!(said.to_string().contains(&refusal.to_string()));
            }
        }
        assert_eq!(
            intake(
                &openssl,
                &release("3.5.11", day, day),
                Provenance::Verified,
                &[&SEVERE],
                day
            ),
            due(&openssl, &release("3.5.11", day, day), &[&SEVERE], day)
        );
    }

    /// Verifies: REQ-DEP-17. The xz 5.6.0 case as a regression oracle: a `point`
    /// line's new series without a fix was still held when its backdoor
    /// was found (released 2024-02-24, found 2024-03-29). Technique:
    /// regression oracle. Oracle: the recorded dates.
    #[test]
    fn xz_5_6_0_was_still_held_when_its_backdoor_was_found() {
        let opened = date(2024, 2, 24);
        let xz = line(Cadence::Point, "5.4.6", Depth::TWO);
        let none: [&dyn Finding; 0] = [];
        assert_eq!(
            due(
                &xz,
                &release("5.6.0", opened, opened),
                &none,
                date(2024, 3, 29)
            ),
            Intake::Hold {
                until: date(2024, 4, 20)
            }
        );
    }

    /// Verifies: REQ-DEP-13, REQ-DEP-14, REQ-DEP-15, REQ-DEP-16, REQ-DEP-17.
    /// Each verdict says itself in words a person reads.
    /// Technique: partition, one of each. Oracle: the words name the
    /// verdict's day or cause.
    #[test]
    fn every_verdict_says_itself() {
        let day = date(2026, 1, 1);
        let said = [
            Intake::Passed(Passed::NotNewer),
            Intake::Passed(Passed::Development),
            Intake::Take {
                profile: Profile::Normal,
                due: day,
            },
            Intake::Take {
                profile: Profile::Emergency,
                due: day,
            },
            Intake::Hold { until: day },
            Intake::Ceiling {
                ceiling: version("6.18"),
            },
            Intake::Person(Concern::Unreleased),
            Intake::Person(Concern::AboveCeiling {
                ceiling: version("6.18"),
            }),
        ]
        .map(|intake| intake.to_string());
        assert_eq!(
            said,
            [
                "passed over: no newer",
                "passed over: a development release",
                "taken, due since 2026-01-01",
                "taken at once, a severe advisory fixed, due since 2026-01-01",
                "held until 2026-01-01",
                "held above the line's ceiling, 6.18",
                "a person's, with an alarm: a severe advisory fixed in a development release alone",
                "a person's, with an alarm raised again each day: a severe advisory fixed above \
                 the line's ceiling, 6.18",
            ]
        );
        assert_eq!(after(Date::MAX, 1), Date::MAX);
    }

    /// Verifies: REQ-DEP-13, REQ-DEP-14, REQ-DEP-15. A person's concern --
    /// a severe fix above the ceiling among them -- sounds its alarm the
    /// day it is raised and again each day after while it stays open,
    /// never once and then silence; no other verdict sounds one (the
    /// coordinator's ruling of 2026-12-24 11:50, decision 2). Technique:
    /// partition of the verdicts, boundary values of the days. Oracle: the
    /// ruling.
    #[test]
    fn a_person_s_concern_is_raised_again_each_day_and_nothing_else_is() {
        let raised = date(2026, 12, 24);
        let ceiling = version("6.18");
        let days = [raised, after(raised, 1), after(raised, 30)];
        for concern in [
            Concern::Refused(Refusal::KeyChanged),
            Concern::Unreleased,
            Concern::AboveCeiling {
                ceiling: ceiling.clone(),
            },
        ] {
            let person = Intake::Person(concern);
            for today in days {
                assert!(person.alarmed(raised, today), "{person} on {today}");
            }
            assert!(!person.alarmed(raised, after(raised, -1)), "{person}");
        }
        for quiet in [
            Intake::Passed(Passed::NotNewer),
            Intake::Hold { until: raised },
            Intake::Ceiling { ceiling },
            Intake::Take {
                profile: Profile::Emergency,
                due: raised,
            },
        ] {
            for today in days {
                assert!(!quiet.alarmed(raised, today), "{quiet} on {today}");
            }
        }
    }

    /// A day in the range the properties draw from.
    fn day() -> impl Strategy<Value = Date> {
        (0i64..4000).prop_map(|offset| {
            date(2020, 1, 1)
                .checked_add(jiff::ToSpan::days(offset))
                .expect("in range")
        })
    }

    fn cadence() -> impl Strategy<Value = Cadence> {
        prop::sample::select(Cadence::ALL.to_vec())
    }

    fn numbers() -> impl Strategy<Value = String> {
        "[0-9]{1,2}\\.[0-9]{1,2}(\\.[0-9]{1,3})?"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-16. A release that fixes a severe advisory for a built
        /// component is never held and never a person's, whatever its
        /// line's class and the release's kind, where its source verified
        /// and no ceiling bounds it. Technique: property. Oracle: rule 2.
        #[test]
        fn a_severe_fix_is_never_held_nor_a_person_s(
            cadence in cadence(),
            pinned in numbers(),
            candidate in numbers(),
            published in day(),
            opened in day(),
            today in day(),
        ) {
            let line = line(cadence, &pinned, Depth::TWO);
            let release = release(&candidate, published, opened);
            let said = intake(&line, &release, Provenance::Verified, &[&ORDINARY, &SEVERE], today);
            match said {
                Intake::Passed(_) => prop_assert!(release.version <= line.pinned),
                Intake::Take { profile, due } => {
                    prop_assert_eq!(profile, Profile::Emergency);
                    // A bypass never delays.
                    prop_assert!(due <= today);
                }
                other => return Err(TestCaseError::fail(format!("{other:?}"))),
            }
        }

        /// Verifies: REQ-DEP-17. A `major` line's next Stable is never a person's
        /// (rule 4). Technique: property. Oracle: the rule.
        #[test]
        fn a_major_line_s_next_stable_is_never_a_person_s(
            pinned in 100u64..200,
            step in 1u64..5,
            published in day(),
            today in day(),
            severe in any::<bool>(),
        ) {
            let line = line(Cadence::Major, &format!("{pinned}.0.1.1"), Depth::ONE);
            let release = release(&format!("{}.0.2.1", pinned + step), published, published);
            let fixes: [&dyn Finding; 1] = [if severe { &SEVERE } else { &ORDINARY }];
            let said = due(&line, &release, &fixes, today);
            prop_assert!(matches!(said, Intake::Take { .. } | Intake::Hold { .. }), "{said:?}");
        }

        /// Verifies: REQ-DEP-17. The rule is monotone in time and idempotent.
        /// Technique: property. Oracle: a release taken on a day is taken,
        /// with the same due day, on every later day, and the same inputs
        /// give the same verdict.
        #[test]
        fn a_release_taken_stays_taken_and_the_same_question_has_one_answer(
            cadence in cadence(),
            pinned in numbers(),
            candidate in numbers(),
            published in day(),
            opened in day(),
            today in day(),
            later in 0i64..400,
            severe in any::<bool>(),
        ) {
            let line = line(cadence, &pinned, Depth::TWO);
            let release = release(&candidate, published, opened);
            let fixes: [&dyn Finding; 1] = [if severe { &SEVERE } else { &ORDINARY }];
            let first = due(&line, &release, &fixes, today);
            prop_assert_eq!(&first, &due(&line, &release, &fixes, today));
            let after = today.checked_add(jiff::ToSpan::days(later)).expect("in range");
            let then = due(&line, &release, &fixes, after);
            match first {
                Intake::Take { profile: Profile::Normal, .. } => prop_assert_eq!(then, first),
                Intake::Take { profile: Profile::Emergency, .. } => {
                    let emergency =
                        matches!(then, Intake::Take { profile: Profile::Emergency, .. });
                    prop_assert!(emergency, "{:?}", then);
                }
                Intake::Hold { until } => {
                    let held = Intake::Hold { until };
                    let taken = Intake::Take { profile: Profile::Normal, due: until };
                    let kept_or_taken = then == held || then == taken;
                    prop_assert!(kept_or_taken, "{:?}", then);
                }
                _ => prop_assert_eq!(then, first),
            }
        }

        /// Verifies: REQ-DEP-16. An advisory the release does not fix as a severe
        /// one changes nothing. Technique: metamorphic. Oracle: the verdict
        /// with and without it.
        #[test]
        fn an_ordinary_advisory_changes_nothing(
            cadence in cadence(),
            pinned in numbers(),
            candidate in numbers(),
            published in day(),
            opened in day(),
            today in day(),
        ) {
            let line = line(cadence, &pinned, Depth::TWO);
            let release = release(&candidate, published, opened);
            let none: [&dyn Finding; 0] = [];
            prop_assert_eq!(
                due(&line, &release, &none, today),
                due(&line, &release, &[&ORDINARY, &ORDINARY], today)
            );
        }
    }
}
