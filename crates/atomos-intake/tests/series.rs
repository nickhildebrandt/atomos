// SPDX-License-Identifier: Apache-2.0

//! The intake rule replayed over upstreams' recorded release series
//! (roadmap M24.9; the debianexit review's recordings, 2026-12-23, and the
//! kernel's and Chromium's, 2026-12-24): each day from the first recorded
//! release to two months past the last, every release out by then is put
//! to [`due`] for the line as it stands, and the line takes the newest one
//! due. The days are the projects' own, not made up -- the kernel's
//! 6.12 longterm series, which at times released twice in a week,
//! Chromium's majors of 2026, curl 8.x, `OpenSSH` 10.x, Unbound 1.2x.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_intake::rule::{Cadence, Intake, Line, Passed, RELEASE_HOLD, Release, due};
use atomos_intake::version::{Depth, Version, read};
use jiff::ToSpan;
use jiff::civil::Date;

/// A recorded release: its version and the day it came out.
struct Recorded {
    version: Version,
    day: Date,
}

/// The releases recorded in `tests/fixtures/series/<name>.tsv`, in the
/// order of their days.
fn recorded(name: &str) -> Vec<Recorded> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/series")
        .join(format!("{name}.tsv"));
    let text = std::fs::read_to_string(&path).expect("the recording");
    let mut releases: Vec<Recorded> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (version, day) = line.split_once('\t').expect("a version and a day");
            Recorded {
                version: read(version).expect(version),
                day: day.parse().expect(day),
            }
        })
        .collect();
    releases.sort_by_key(|release| release.day);
    releases
}

/// `days` days after `day`.
fn after(day: Date, days: i64) -> Date {
    day.checked_add(days.days()).expect("in range")
}

/// The series `name` replayed for a line of `cadence` whose series are
/// named by `depth`, pinned at first to its first release: what the line
/// took, and on which day.
fn replayed(name: &str, cadence: Cadence, depth: Depth) -> Vec<(Version, Date)> {
    let releases = recorded(name);
    assert!(releases.len() > 4, "{name}: a series, not a release");
    // The day each series opened: its first recorded release's.
    let opened = |version: &Version| {
        releases
            .iter()
            .find(|release| release.version.series(depth) == version.series(depth))
            .map(|release| release.day)
            .expect("its own release at least")
    };
    let mut pinned = releases[0].version.clone();
    // The line starts pinned to the first release, the day it came out.
    let mut taken = vec![(pinned.clone(), releases[0].day)];
    let last = releases
        .iter()
        .map(|release| release.day)
        .max()
        .expect("days");
    let mut today = releases[0].day;
    while today <= after(last, 60) {
        let line = Line {
            cadence,
            pinned: pinned.clone(),
            depth,
            odd_minors: false,
            ceiling: None,
            authorities: BTreeSet::new(),
        };
        let mut newest: Option<&Version> = None;
        for out in releases.iter().filter(|release| release.day <= today) {
            let release = Release {
                version: out.version.clone(),
                published: out.day,
                series_opened: opened(&out.version),
            };
            match due(&line, &release, &[], today) {
                Intake::Take {
                    due,
                    fast_lane: None,
                } => {
                    assert!(
                        due >= after(out.day, RELEASE_HOLD) && due <= today,
                        "{name}: {} taken on {today}, due {due}, out {}",
                        out.version,
                        out.day
                    );
                    if newest.is_none_or(|newest| out.version > *newest) {
                        newest = Some(&out.version);
                    }
                }
                Intake::Hold { until } => assert!(until > today, "{name}: {}", out.version),
                Intake::Passed(Passed::NotNewer) => {}
                other => panic!("{name}: {} on {today}: {other}", out.version),
            }
        }
        if let Some(newest) = newest {
            pinned = newest.clone();
            taken.push((newest.clone(), today));
        }
        // No release waits past its own week where the project ships its
        // fixes in it: every one out a week is at or below the pin.
        if cadence != Cadence::Point {
            for out in releases
                .iter()
                .filter(|release| after(release.day, RELEASE_HOLD) <= today)
            {
                assert!(
                    out.version <= pinned,
                    "{name}: {} out since {} and not taken by {today}, pinned {pinned}",
                    out.version,
                    out.day
                );
            }
        }
        today = after(today, 1);
    }
    let newest = releases
        .iter()
        .map(|release| &release.version)
        .max()
        .expect("releases");
    assert_eq!(
        &pinned, newest,
        "{name}: the line ends on the newest release"
    );
    taken
}

/// Verifies: REQ-DEP-17. A longterm series a project maintains (`point`)
/// is followed release by release, each taken a week after it came out --
/// the kernel's 6.12.41 to 6.12.122, which at times released twice in a
/// week -- and the line is never more than a week behind a release (the
/// archreview of onewatch, finding 7). Technique: replay of the recorded
/// series. Oracle: rule 1, and the days the project released on.
#[test]
fn the_kernel_s_longterm_series_is_followed_a_week_behind() {
    let taken = replayed("kernel-6.12", Cadence::Point, Depth::TWO);
    let releases = recorded("kernel-6.12");
    for release in &releases {
        let caught_up = taken
            .iter()
            .find(|(version, _)| *version >= release.version)
            .map(|(_, day)| *day)
            .expect("taken in the end");
        assert!(
            caught_up <= after(release.day, RELEASE_HOLD),
            "{} out {} and reached on {caught_up}",
            release.version,
            release.day
        );
    }
    // Two releases within a week starve nothing: the later one is taken
    // when its own week has passed, and the earlier one at its own.
    assert!(
        releases
            .windows(2)
            .any(|pair| pair[1].day < after(pair[0].day, RELEASE_HOLD)),
        "the recording holds releases closer than a week"
    );
}

/// Verifies: REQ-DEP-17. A project whose next Stable is a new major
/// (`major`) is followed major by major, each a week after it came out,
/// and never put to a person -- Chromium's majors of 2026. Technique:
/// replay of the recorded series. Oracle: rules 1 and 4.
#[test]
fn chromium_s_majors_of_2026_are_each_taken_a_week_after_they_came_out() {
    let taken = replayed("chromium", Cadence::Major, Depth::ONE);
    let majors: std::collections::BTreeSet<u64> =
        taken.iter().map(|(version, _)| version.number(0)).collect();
    assert!(majors.len() >= 15, "{majors:?}");
}

/// Verifies: REQ-DEP-17. A project that ships its fixes in its next minor
/// (`series`) is followed into each new series a week after it came out,
/// never held eight weeks -- curl 8.x, `OpenSSH` 10.x, Unbound 1.2x.
/// Technique: replay of the recorded series. Oracle: rules 1 and 3, the
/// days the projects released on.
#[test]
fn a_series_project_s_new_minors_are_each_taken_a_week_after_they_came_out() {
    for name in ["curl", "openssh", "unbound"] {
        let taken = replayed(name, Cadence::Series, Depth::TWO);
        let series: std::collections::BTreeSet<String> = taken
            .iter()
            .map(|(version, _)| version.series(Depth::TWO).to_string())
            .collect();
        assert!(series.len() >= 3, "{name}: {series:?}");
    }
}
