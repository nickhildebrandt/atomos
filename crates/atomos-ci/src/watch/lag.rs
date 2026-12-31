// SPDX-License-Identifier: Apache-2.0

//! How far each part the watch reads for versions is behind its upstream
//! (decision 0412 point 3; the measure of roadmap M0.527): the releases
//! after the one it follows, the days since the first of them came out,
//! the day of its newest release, and its open advisories -- each part a
//! row, and summed per kind of part for the release notes.
//!
//! A part whose upstream published nothing for a year and has an open
//! advisory -- a vulnerability, or an informational `unmaintained` one --
//! is an item of its own, a **quiet upstream**: its maintainers may be gone
//! while a weakness stands (the study upkeepstudy: 66 crates of crates.io
//! the locks pin published nothing in the year to 2026-12-27). The
//! advisories are the watch's items of the weakness trigger, which the one
//! advisory matcher gives (roadmap M24.10); an item of an advisory still
//! embargoed is counted in no published row, and a quiet upstream known by
//! embargoed advisories alone is embargoed with them.

use std::collections::BTreeSet;

use atomos_intake::version::Version;
use jiff::civil::Date;

use super::items::{Found, Key, Part, Trigger, Urgency, before};

/// Days without a release after which an upstream with an open advisory is
/// quiet: a year.
pub const QUIET_DAYS: i64 = 365;

/// What an item of a quiet upstream is of, in its key's release.
pub const QUIET: &str = "quiet";

/// How far one part is behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lag {
    /// Where atomos holds it: the crates that follow it, or the locks.
    pub place: String,
    /// Its upstream.
    pub subject: String,
    /// Its kind of part.
    pub kind: Part,
    /// The release, tag or commit it follows.
    pub follows: String,
    /// The newest release after it, where there is one.
    pub newest: Option<String>,
    /// How many releases -- or, of a commit followed, commits that change
    /// what it follows -- came after it.
    pub behind: usize,
    /// The days since the first of them came out, nought where none did.
    pub days: i64,
    /// The day the first of them came out.
    pub since: Option<Date>,
    /// The day its newest release came out, whatever it follows.
    pub last: Option<Date>,
    /// Its open advisories, public ones alone.
    pub advisories: usize,
}

/// A release as the lag counts it: its version, as the upstream writes it,
/// and the day it came out where the source says one. Yanked releases and
/// those of a development series are none.
pub type Release<'a> = (Version, &'a str, Option<Date>);

/// The lag on `today` of the part at `place` that follows `subject`'s
/// `follows` among its upstream's `releases`; none where `follows` reads as
/// no version.
#[must_use]
pub fn measured<'a>(
    (place, subject): (&str, &str),
    follows: &str,
    releases: impl IntoIterator<Item = Release<'a>>,
    today: Date,
) -> Option<Lag> {
    let pinned = super::survey::release_of(follows)?;
    let releases: Vec<Release<'a>> = releases.into_iter().collect();
    let newer: Vec<&Release<'a>> = releases
        .iter()
        .filter(|(version, _, _)| *version > pinned)
        .collect();
    let since = newer.iter().filter_map(|(_, _, day)| *day).min();
    Some(Lag {
        place: place.to_owned(),
        subject: subject.to_owned(),
        kind: Part::Source,
        follows: follows.to_owned(),
        newest: newer
            .iter()
            .max_by(|one, other| one.0.cmp(&other.0))
            .map(|(_, written, _)| (*written).to_owned()),
        behind: newer.len(),
        days: since.map_or(0, |since| (today - since).get_days().into()),
        since,
        last: releases.iter().filter_map(|(_, _, day)| *day).max(),
        advisories: 0,
    })
}

/// The lag of a part followed at a commit: `behind` commits after it that
/// change what it follows, the first of them on `since`, the newest
/// commit of its branch on `last`.
#[must_use]
pub fn of_commits(
    (place, subject): (&str, &str),
    follows: &str,
    (behind, newest): (usize, Option<&str>),
    (since, last): (Option<Date>, Option<Date>),
    today: Date,
) -> Lag {
    Lag {
        place: place.to_owned(),
        subject: subject.to_owned(),
        kind: Part::Source,
        follows: follows.to_owned(),
        newest: newest.map(str::to_owned),
        behind,
        days: since.map_or(0, |since| (today - since).get_days().into()),
        since,
        last,
        advisories: 0,
    }
}

/// `lags` with each one's open advisories among `current`, the items a run
/// found -- its public ones counted -- and, where an upstream published
/// nothing for [`QUIET_DAYS`] and has one, the item of a quiet upstream:
/// one for each place and upstream, however many versions of it the place
/// pins, so that no key is found twice.
#[must_use]
pub fn advised(lags: Vec<Lag>, current: &[Found], today: Date) -> (Vec<Lag>, Vec<Found>) {
    let mut quiet: Vec<Found> = Vec::new();
    let lags = lags
        .into_iter()
        .map(|lag| {
            let (lag, item) = advised_one(lag, current, today);
            if let Some(item) = item
                && !quiet.iter().any(|one| one.key == item.key)
            {
                quiet.push(item);
            }
            lag
        })
        .collect();
    (lags, quiet)
}

/// `lag` with its open advisories among `current`, and its item of a quiet
/// upstream where it is one.
fn advised_one(mut lag: Lag, current: &[Found], today: Date) -> (Lag, Option<Found>) {
    let weaknesses: Vec<(&Found, bool)> = current
        .iter()
        .filter(|found| found.key.directory == lag.place && found.key.upstream == lag.subject)
        .filter_map(|found| match found.trigger {
            Trigger::Weakness { embargoed } => Some((found, embargoed)),
            Trigger::Version | Trigger::Date { .. } => None,
        })
        .collect();
    lag.advisories = weaknesses
        .iter()
        .filter(|(_, embargoed)| !embargoed)
        .count();
    let quiet = lag
        .last
        .filter(|last| *last < before(today, QUIET_DAYS) && !weaknesses.is_empty())
        .map(|last| {
            // Published where one advisory is public, and then naming the
            // public ones alone: an embargoed advisory is named by no item
            // a table may hold.
            let embargoed = weaknesses.iter().all(|(_, embargoed)| *embargoed);
            let named: Vec<&str> = weaknesses
                .iter()
                .filter(|(_, held)| embargoed || !held)
                .map(|(found, _)| found.key.release.as_str())
                .collect();
            Found {
                key: Key::new(&lag.place, &lag.subject, QUIET),
                part: lag.kind,
                trigger: Trigger::Weakness { embargoed },
                urgency: Urgency::Routine,
                due: today,
                what: format!(
                    "{} has published no release since {last}, {} day(s) ago, and {} open \
                     advisory(ies) name it ({}): its upstream has gone quiet -- find a maintained \
                     successor, or take it over as atomos's own (decision 0412 point 3)",
                    lag.subject,
                    (today - last).get_days(),
                    named.len(),
                    named.join(", ")
                ),
            }
        });
    (lag, quiet)
}

/// The lag of one kind of part, summed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summed {
    /// The kind.
    pub kind: Part,
    /// How many parts of it were read for versions.
    pub parts: usize,
    /// How many of them are behind.
    pub behind: usize,
    /// The releases they are behind, together.
    pub versions: usize,
    /// The days they are behind, together.
    pub days: i64,
    /// The most days one of them is behind.
    pub oldest: i64,
    /// Their open public advisories, each part's counted once however
    /// many versions of it a place pins.
    pub advisories: usize,
}

/// `lags` summed per kind of part, every kind a row in its order, nought
/// where none of it was read.
#[must_use]
pub fn summed(lags: &[Lag]) -> Vec<Summed> {
    Part::ALL
        .into_iter()
        .map(|kind| {
            let mut sum = Summed {
                kind,
                parts: 0,
                behind: 0,
                versions: 0,
                days: 0,
                oldest: 0,
                advisories: 0,
            };
            // An advisory names a part, not one of its versions: the
            // versions of one part a place pins share them.
            let mut counted: BTreeSet<(&str, &str)> = BTreeSet::new();
            for lag in lags.iter().filter(|lag| lag.kind == kind) {
                sum.parts += 1;
                sum.behind += usize::from(lag.behind > 0);
                sum.versions += lag.behind;
                sum.days = sum.days.saturating_add(lag.days);
                sum.oldest = sum.oldest.max(lag.days);
                if counted.insert((&lag.place, &lag.subject)) {
                    sum.advisories += lag.advisories;
                }
            }
            sum
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! The lag counted from what a source lists, and the quiet upstream at
    //! its year's boundary; the oracle is the brief watchall's item 5.

    use jiff::civil::{Date, date};

    use super::{Lag, QUIET, advised, advised_one, measured, of_commits, summed};
    use crate::watch::items::{Found, Key, Part, Trigger, Urgency};
    use crate::watch::survey::release_of;

    const TODAY: Date = date(2099, 6, 1);

    fn release(
        version: &str,
        day: Option<Date>,
    ) -> (atomos_intake::version::Version, &str, Option<Date>) {
        (release_of(version).expect("a version"), version, day)
    }

    /// Verifies: REQ-DEP-293.
    /// Technique: partition -- a part behind by two releases, the first's
    /// day its days; one at the newest; one whose newer release names no
    /// day; one that follows no version. Each kind summed, every kind a
    /// row.
    #[test]
    fn a_part_s_lag_is_its_releases_and_days_behind() {
        let releases = [
            release("1.0.0", Some(date(2099, 1, 1))),
            release("1.1.0", Some(date(2099, 5, 1))),
            release("1.2.0", Some(date(2099, 5, 21))),
        ];
        let lag =
            measured(("crates/a", "lib"), "1.0.0", releases.clone(), TODAY).expect("a version");
        assert_eq!(
            (
                lag.behind,
                lag.days,
                lag.since,
                lag.last,
                lag.newest.as_deref()
            ),
            (
                2,
                31,
                Some(date(2099, 5, 1)),
                Some(date(2099, 5, 21)),
                Some("1.2.0")
            )
        );
        let current = measured(("crates/a", "lib"), "1.2.0", releases, TODAY).expect("a version");
        assert_eq!(
            (current.behind, current.days, current.newest.as_deref()),
            (0, 0, None)
        );
        let undated = measured(
            ("Cargo.lock", "dep"),
            "0.1.0",
            [release("0.1.0", None), release("0.2.0", None)],
            TODAY,
        )
        .expect("a version");
        assert_eq!((undated.behind, undated.days, undated.last), (1, 0, None));
        assert_eq!(measured(("x", "y"), "main", [], TODAY), None);
        let commits = of_commits(
            ("crates/h", "hayro"),
            "a".repeat(40).as_str(),
            (3, Some("bbbbbbbbbbbb")),
            (Some(date(2099, 5, 30)), Some(date(2099, 5, 31))),
            TODAY,
        );
        assert_eq!((commits.behind, commits.days), (3, 2));
        let sums = summed(&[lag.clone(), current, undated, commits]);
        assert_eq!(
            sums.iter().map(|sum| sum.kind).collect::<Vec<_>>(),
            Part::ALL
        );
        let source = &sums[0];
        assert_eq!(
            (
                source.parts,
                source.behind,
                source.versions,
                source.days,
                source.oldest
            ),
            (4, 3, 6, 33, 31)
        );
        assert_eq!((sums[1].parts, sums[1].days), (0, 0));
    }

    fn weakness(lag: &Lag, id: &str, embargoed: bool) -> Found {
        Found {
            key: Key::new(&lag.place, &lag.subject, id),
            part: Part::Source,
            trigger: Trigger::Weakness { embargoed },
            urgency: Urgency::Urgent,
            due: TODAY,
            what: "w".to_owned(),
        }
    }

    /// Verifies: REQ-DEP-293.
    /// Technique: boundary -- an upstream whose newest release is a year
    /// old to the day, and a day more; with an open advisory and without;
    /// its advisories counted public alone, and a quiet upstream known by
    /// an embargoed advisory alone embargoed with it.
    #[test]
    fn an_upstream_quiet_for_a_year_with_an_open_advisory_is_an_item() {
        let at = |last: Date| {
            measured(
                ("Cargo.lock", "old"),
                "1.0.0",
                [release("1.0.0", Some(last))],
                TODAY,
            )
            .expect("a version")
        };
        let year = date(2098, 6, 1);
        let lag = at(year);
        let open = [weakness(&lag, "RUSTSEC-2099-0001", false)];
        let (counted, quiet) = advised_one(lag.clone(), &open, TODAY);
        assert_eq!((counted.advisories, quiet), (1, None));
        let older = at(date(2098, 5, 31));
        let (_, quiet) = advised_one(older.clone(), &[], TODAY);
        assert_eq!(quiet, None);
        let (counted, quiet) = advised_one(
            older.clone(),
            &[weakness(&older, "RUSTSEC-2099-0001", false)],
            TODAY,
        );
        let quiet = quiet.expect("quiet");
        assert_eq!(counted.advisories, 1);
        assert_eq!(quiet.key, Key::new("Cargo.lock", "old", QUIET));
        assert_eq!(quiet.trigger, Trigger::Weakness { embargoed: false });
        assert!(
            quiet.what.starts_with(
                "old has published no release since 2098-05-31, 366 day(s) ago, and 1 open advisory(ies) name it (RUSTSEC-2099-0001)"
            ),
            "{}",
            quiet.what
        );
        let (counted, quiet) =
            advised_one(older.clone(), &[weakness(&older, "GHSA-x", true)], TODAY);
        assert_eq!(counted.advisories, 0);
        assert_eq!(
            quiet.map(|quiet| quiet.trigger),
            Some(Trigger::Weakness { embargoed: true })
        );
        // One public, one embargoed: published, naming the public one
        // alone.
        let (counted, quiet) = advised_one(
            older.clone(),
            &[
                weakness(&older, "RUSTSEC-2099-0001", false),
                weakness(&older, "GHSA-held", true),
            ],
            TODAY,
        );
        let quiet = quiet.expect("quiet");
        assert_eq!(counted.advisories, 1);
        assert_eq!(quiet.trigger, Trigger::Weakness { embargoed: false });
        assert!(!quiet.what.contains("GHSA-held"), "{}", quiet.what);
        assert!(
            quiet
                .what
                .contains("1 open advisory(ies) name it (RUSTSEC-2099-0001)")
        );
        // Another part's advisory, or an item of another trigger, is none
        // of this part's.
        let other = Found {
            key: Key::new("Cargo.lock", "another", "RUSTSEC-2099-0002"),
            ..weakness(&older, "x", false)
        };
        let version = Found::version(
            Key::new("Cargo.lock", "old", "1.1.0"),
            Urgency::Routine,
            TODAY,
            "w".to_owned(),
        );
        assert_eq!(advised_one(older, &[other, version], TODAY).1, None);
    }

    /// Verifies: REQ-DEP-293.
    /// Technique: scenario -- one lock pins one crate at two versions, the
    /// crate quiet for a year with an open advisory: one item of a quiet
    /// upstream, never one a version, and the advisory summed once; a
    /// crate quiet beside it in another lock an item of its own.
    #[test]
    fn two_versions_of_one_quiet_crate_in_one_lock_are_one_item() {
        let last = Some(date(2098, 5, 31));
        let pinned = |place: &str, follows: &str| {
            measured(
                (place, "old"),
                follows,
                [release("0.3.0", last), release("0.4.0", last)],
                TODAY,
            )
            .expect("a version")
        };
        let lags = vec![
            pinned("Cargo.lock", "0.3.0"),
            pinned("Cargo.lock", "0.4.0"),
            pinned("fuzz/Cargo.lock", "0.4.0"),
        ];
        let open = [
            weakness(&lags[0], "RUSTSEC-2099-0001", false),
            weakness(&lags[2], "RUSTSEC-2099-0001", false),
        ];
        let (counted, quiet) = advised(lags, &open, TODAY);
        assert_eq!(
            counted.iter().map(|lag| lag.advisories).collect::<Vec<_>>(),
            [1, 1, 1]
        );
        assert_eq!(
            quiet.iter().map(|item| &item.key).collect::<Vec<_>>(),
            [
                &Key::new("Cargo.lock", "old", QUIET),
                &Key::new("fuzz/Cargo.lock", "old", QUIET)
            ]
        );
        // Each lock's part counted once in its kind's sum.
        assert_eq!(summed(&counted)[0].advisories, 2);
    }
}
