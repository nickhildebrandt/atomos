// SPDX-License-Identifier: Apache-2.0

//! The backup's one schedule (roadmap M10.24, M10.8; REQ-BACKUP-213): when
//! each machine snapshots its pools, when its hub pulls them and when the
//! hub thins what it holds -- three times of one interval, `backup.every`,
//! the two offsets between them stated once ([`PULLED_AFTER_HOURS`],
//! [`THINNED_AFTER_HOURS`]).
//!
//! Every time is written in UTC, systemd's `UTC` after the time of day
//! (systemd.time(7)), so that no zone's change of time reaches it. systemd
//! passes over a local time the machine's zone does not have on a day, and
//! `Persistent=yes` makes none of it up, as a run that never fell due was
//! not missed: written in the machine's zone, the hub's 02:00 would be
//! skipped on the day the clocks go forward at it -- `Europe/Berlin`'s last
//! Sunday of March, `America/New_York`'s second Sunday of March -- and a
//! machine's midnight in `America/Santiago`, whose clocks skip it on the
//! first Sunday of September (norms-r14, measured with systemd 257). A time
//! of UTC elapses on every day of every zone, an elapsed day apart, and a
//! tzdata update changes none of them: what moves is only the local time a
//! person sees a run at, by the zone's own change -- a snapshot at 01:00 in
//! Berlin's winter is one at 02:00 in its summer.
//!
//! The days are counted in UTC too: every day, every Monday, or the first
//! of each month and every so many days after it within the month, whose
//! last stretch may be the shorter ([`Schedule::every`]). So two elapses
//! of the snapshot timer are never further apart than `backup.every` in
//! elapsed time, and the pull timer's and the thinning timer's elapses
//! follow each of its elapses by their offsets exactly, on the days of a
//! change of time as on every other. These are the timers' elapses: each
//! timer then puts its start off by up to its spread, an hour drawn anew
//! at every elapse (`RandomizedDelaySec=1h`, no `FixedRandomDelay=`), so
//! two snapshots themselves may lie up to an hour further apart, and a
//! pull starts one to three hours after its snapshot.
//!
//! Each time ([`Calendar`]) says its `OnCalendar=` text, written in the form
//! systemd shows it back -- `systemctl show --property=TimersCalendar`,
//! `systemd-analyze calendar`'s normalised form -- so that what the timer
//! says and what its claim looks for are one text; and it answers its own
//! runs after a moment, by jiff's calendar (decision 0107), which the oracle
//! test holds against systemd's in every zone of the image's tzdata.

use jiff::Timestamp;
use jiff::civil::{Date, Weekday};
use jiff::tz::Offset;

use super::LONGEST_DAYS;

/// The hour of the day, in UTC, at which each machine snapshots its pools:
/// the first, its timer spreading the starts over that hour, so that the
/// machines of a site do not all snapshot at once.
pub const SNAPSHOT_HOUR: i8 = 0;

/// How many hours after the snapshots the hub pulls them: two -- the
/// snapshots, spread over their first hour, have all been taken an hour
/// before the first pull starts, and the pulls in turn spread over theirs.
pub const PULLED_AFTER_HOURS: i8 = 2;

/// How many hours after the snapshots the hub thins what it holds, every
/// day: four -- after the pulls, spread over their hour, have had another
/// to run, so that what a pull received is there to be counted as the
/// newest before anything older is thinned.
pub const THINNED_AFTER_HOURS: i8 = 4;

// The three fall in one day of UTC, in their order: a pull or a thinning
// past midnight would fall on the day after its snapshot, and on a day the
// interval does not start a new one.
const _: () = assert!(
    0 <= SNAPSHOT_HOUR
        && 0 < PULLED_AFTER_HOURS
        && PULLED_AFTER_HOURS < THINNED_AFTER_HOURS
        && SNAPSHOT_HOUR + THINNED_AFTER_HOURS < 24
);

/// The days a time of the backup's falls on, counted in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Days {
    /// Every day: `backup.every` one day.
    Daily,
    /// Every Monday: seven days.
    Mondays,
    /// The first of each month and every so many days after it within the
    /// month, from two to [`LONGEST_DAYS`] but seven.
    OfTheMonth(u64),
}

/// One time of the backup's schedule: a time of day in UTC on its days --
/// every day, every Monday, or the first of each month and every so many
/// days after it. Made by [`Schedule::every`] alone, so that every one is
/// written in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Calendar {
    /// The days it falls on.
    days: Days,
    /// The hour of the day, in UTC.
    hour: i8,
}

impl Calendar {
    /// Its `OnCalendar=` value, written as systemd shows it back
    /// (`TimersCalendar`, the normalised form of `systemd-analyze
    /// calendar`): `*-*-* 00:00:00 UTC`, `Mon *-*-* 00:00:00 UTC`,
    /// `*-*-01/14 02:00:00 UTC`.
    #[must_use]
    pub fn on_calendar(&self) -> String {
        let days = match self.days {
            Days::Daily => "*-*-*".to_owned(),
            Days::Mondays => "Mon *-*-*".to_owned(),
            Days::OfTheMonth(days) => format!("*-*-01/{days}"),
        };
        format!("{days} {:02}:00:00 UTC", self.hour)
    }

    /// Whether `date`, a day of UTC, is one it falls on.
    fn falls_on(&self, date: Date) -> bool {
        match self.days {
            Days::Daily => true,
            Days::Mondays => date.weekday() == Weekday::Monday,
            Days::OfTheMonth(days) => (u64::from(date.day().unsigned_abs()) - 1) % days == 0,
        }
    }

    /// The moments it elapses at after `moment`, the first the earliest
    /// later than it: each of its days, from `moment`'s in UTC, at its hour
    /// -- what systemd's timer elapses at, whatever the machine's zone. The
    /// series ends where jiff's calendar does, in the year 9999.
    pub fn runs_after(self, moment: Timestamp) -> impl Iterator<Item = Timestamp> {
        Offset::UTC
            .to_datetime(moment)
            .date()
            .series(jiff::Span::new().days(1))
            .filter(move |date| self.falls_on(*date))
            .map_while(move |date| Offset::UTC.to_timestamp(date.at(self.hour, 0, 0, 0)).ok())
            .skip_while(move |run| *run <= moment)
    }
}

/// The backup's three times of one interval: each machine's snapshots, its
/// hub's pull of them, and the hub's thinning of what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// `backup.every`, in days.
    days: u64,
    /// When each machine snapshots its pools.
    snapshot: Calendar,
    /// When the hub pulls each machine: [`PULLED_AFTER_HOURS`] after.
    pull: Calendar,
    /// When the hub thins what it holds: every day, [`THINNED_AFTER_HOURS`]
    /// after the snapshots' hour.
    thinning: Calendar,
}

/// As the configuration writes it: `backup.every`, in days; its times
/// follow from them ([`Schedule::every`]).
impl serde::Serialize for Schedule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.days)
    }
}

impl Schedule {
    /// The schedule of a backup every `days` days: every day for one, every
    /// Monday for seven, and for any other number up to [`LONGEST_DAYS`] the
    /// first of each month and every `days` days after it within the month
    /// -- so that two elapses of a timer are never further apart than
    /// `days`, a month's last stretch the shorter where the month's days are
    /// not a multiple of them; each start is put off by up to the timer's
    /// spread hour beyond its elapse. None for a number of days no backup
    /// is made at, which
    /// `backup.every` refuses as it is read.
    #[must_use]
    pub fn every(days: u64) -> Option<Self> {
        let of_days = match days {
            1 => Days::Daily,
            7 => Days::Mondays,
            2..=LONGEST_DAYS => Days::OfTheMonth(days),
            _ => return None,
        };
        Some(Self {
            days,
            snapshot: Calendar {
                days: of_days,
                hour: SNAPSHOT_HOUR,
            },
            pull: Calendar {
                days: of_days,
                hour: SNAPSHOT_HOUR + PULLED_AFTER_HOURS,
            },
            thinning: Calendar {
                days: Days::Daily,
                hour: SNAPSHOT_HOUR + THINNED_AFTER_HOURS,
            },
        })
    }

    /// `backup.every`, in days.
    #[must_use]
    pub const fn days(&self) -> u64 {
        self.days
    }

    /// When each machine snapshots its pools.
    #[must_use]
    pub const fn snapshot(&self) -> Calendar {
        self.snapshot
    }

    /// When the hub pulls each machine it holds the backups of.
    #[must_use]
    pub const fn pull(&self) -> Calendar {
        self.pull
    }

    /// When the hub thins what it holds.
    #[must_use]
    pub const fn thinning(&self) -> Calendar {
        self.thinning
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::LazyLock;

    use jiff::Timestamp;
    use jiff::tz::TimeZone;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::test_runner::TestCaseError;

    use super::{Calendar, LONGEST_DAYS, PULLED_AFTER_HOURS, Schedule, THINNED_AFTER_HOURS};

    /// Seconds in an hour and in a day of UTC, which has no change of time.
    const HOUR: i64 = 3600;
    const DAY: i64 = 24 * HOUR;

    /// A moment, written as RFC 3339 writes it in UTC.
    fn at(moment: &str) -> Timestamp {
        moment.parse().expect("a moment")
    }

    /// The schedule of a backup every `days` days.
    fn every(days: u64) -> Schedule {
        Schedule::every(days).expect("a backup's interval")
    }

    /// The first `count` runs of `calendar` after `moment`, each as RFC 3339
    /// writes it in UTC.
    fn runs(calendar: Calendar, moment: &str, count: usize) -> Vec<String> {
        calendar
            .runs_after(at(moment))
            .take(count)
            .map(|run| run.to_string())
            .collect()
    }

    /// Verifies: REQ-BACKUP-213. Technique: partition, boundary. Oracle:
    /// specification -- docs/modules/backup.md's row of `backup.every`: a
    /// day, a week, any other whole number of days from the first of the
    /// month up to 30 days, the snapshots at 00:00 UTC, the pulls two hours
    /// after, the thinning daily at 04:00 UTC, each as systemd shows it back.
    #[test]
    fn each_interval_s_three_times_are_written_in_utc_as_systemd_shows_them_back() {
        for (days, snapshot, pull) in [
            (1, "*-*-* 00:00:00 UTC", "*-*-* 02:00:00 UTC"),
            (2, "*-*-01/2 00:00:00 UTC", "*-*-01/2 02:00:00 UTC"),
            (7, "Mon *-*-* 00:00:00 UTC", "Mon *-*-* 02:00:00 UTC"),
            (14, "*-*-01/14 00:00:00 UTC", "*-*-01/14 02:00:00 UTC"),
            (29, "*-*-01/29 00:00:00 UTC", "*-*-01/29 02:00:00 UTC"),
            (30, "*-*-01/30 00:00:00 UTC", "*-*-01/30 02:00:00 UTC"),
        ] {
            let schedule = every(days);
            assert_eq!(
                (
                    schedule.days(),
                    schedule.snapshot().on_calendar(),
                    schedule.pull().on_calendar(),
                    schedule.thinning().on_calendar()
                ),
                (
                    days,
                    snapshot.to_owned(),
                    pull.to_owned(),
                    "*-*-* 04:00:00 UTC".to_owned()
                ),
                "{days} days"
            );
        }
        // No backup is made more often than daily, nor further apart than
        // a month holds a second start.
        assert_eq!(LONGEST_DAYS, 30);
        assert_eq!((Schedule::every(0), Schedule::every(31)), (None, None));
    }

    /// Verifies: REQ-BACKUP-213. Technique: scenario. Oracle: specification
    /// -- each run at its hour of UTC on its days, so that the days norms-r14
    /// measured skipped or stretched under a local time, with systemd 257,
    /// each hold their run: `Europe/Berlin`'s 2026-03-29,
    /// `America/New_York`'s and `America/Chicago`'s 2026-03-08, an interval
    /// of 14 days over Berlin's 29th of March, and
    /// `America/Santiago`'s 2026-09-06, whose clocks skip local midnight. What
    /// a person there sees is the run's local time, which moves by the
    /// change: Berlin's offsets +01:00 and +02:00, New York's -05:00 and
    /// -04:00, Santiago's -04:00 and -03:00.
    #[test]
    fn a_day_whose_clocks_change_holds_each_time_s_run_an_elapsed_day_after_the_last() {
        let daily = every(1);
        assert_eq!(
            runs(daily.pull(), "2026-03-27T12:00:00Z", 3),
            [
                "2026-03-28T02:00:00Z",
                "2026-03-29T02:00:00Z",
                "2026-03-30T02:00:00Z"
            ]
        );
        assert_eq!(
            runs(daily.pull(), "2026-03-07T12:00:00Z", 3),
            [
                "2026-03-08T02:00:00Z",
                "2026-03-09T02:00:00Z",
                "2026-03-10T02:00:00Z"
            ]
        );
        assert_eq!(
            runs(daily.snapshot(), "2026-09-05T00:00:00Z", 3),
            [
                "2026-09-06T00:00:00Z",
                "2026-09-07T00:00:00Z",
                "2026-09-08T00:00:00Z"
            ]
        );
        assert_eq!(
            runs(daily.thinning(), "2026-03-28T04:00:00Z", 2),
            ["2026-03-29T04:00:00Z", "2026-03-30T04:00:00Z"]
        );
        // Every 14 days: the 1st, the 15th and the 29th, Berlin's day of
        // change among them, and the 1st again, two days on.
        assert_eq!(
            runs(every(14).snapshot(), "2026-03-01T00:00:00Z", 4),
            [
                "2026-03-15T00:00:00Z",
                "2026-03-29T00:00:00Z",
                "2026-04-01T00:00:00Z",
                "2026-04-15T00:00:00Z"
            ]
        );
        // In a leap year the 29th of February is the 15th's next, and the
        // 1st of March the next after a day.
        assert_eq!(
            runs(every(14).snapshot(), "2028-02-14T00:00:00Z", 3),
            [
                "2028-02-15T00:00:00Z",
                "2028-02-29T00:00:00Z",
                "2028-03-01T00:00:00Z"
            ]
        );
        // Every Monday.
        assert_eq!(
            runs(every(7).pull(), "2026-03-29T02:00:00Z", 2),
            ["2026-03-30T02:00:00Z", "2026-04-06T02:00:00Z"]
        );
        // What a person sees: the local times, moved by the change.
        for (zone, moment, seen) in [
            (
                "Europe/Berlin",
                "2026-03-28T12:00:00Z",
                ["2026-03-29T01:00:00+01:00", "2026-03-30T02:00:00+02:00"],
            ),
            (
                "America/New_York",
                "2026-03-07T12:00:00Z",
                ["2026-03-07T19:00:00-05:00", "2026-03-08T20:00:00-04:00"],
            ),
            (
                "America/Santiago",
                "2026-09-05T00:00:00Z",
                ["2026-09-05T20:00:00-04:00", "2026-09-06T21:00:00-03:00"],
            ),
        ] {
            let zone = TimeZone::get(zone).expect("a zone of the tz database");
            let local: Vec<String> = daily
                .snapshot()
                .runs_after(at(moment))
                .take(2)
                .map(|run| {
                    run.to_zoned_datetime(zone.clone())
                        .strftime("%FT%T%:z")
                        .to_string()
                })
                .collect();
            assert_eq!(local, seen, "{zone:?}");
        }
    }

    /// Every zone of the tz database the tests run with.
    static ZONES: LazyLock<Vec<String>> = LazyLock::new(|| {
        let zones: Vec<String> = jiff::tz::db()
            .available()
            .map(|name| name.as_str().to_owned())
            .collect();
        assert!(!zones.is_empty(), "the tz database names no zone");
        zones
    });

    /// What holds of the backup's runs every `days` days from `before` hours
    /// before the `nth` change of time `zone` has from the start of `year`,
    /// or from its start where the zone has no change after it: for ten
    /// weeks, each snapshot an elapsed whole number of days after the last,
    /// `days` of them but where it starts a month anew, never more; the
    /// pulls the snapshots one to one, each their offset after its own in
    /// elapsed seconds, and none between; the thinning its offset after
    /// each snapshot and every elapsed day. The zone only places the window
    /// on its day of change: the runs are answered without it.
    fn holds_around(
        zone: &str,
        year: i16,
        nth: usize,
        before: i64,
        days: u64,
    ) -> Result<(), TestCaseError> {
        let tz =
            TimeZone::get(zone).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        let start = jiff::civil::date(year, 1, 1)
            .to_zoned_datetime(tz.clone())
            .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?
            .timestamp();
        let change = tz
            .following(start)
            .take(4)
            .nth(nth)
            .map_or(start, |transition| transition.timestamp());
        let from = Timestamp::from_second(change.as_second() - before * HOUR)
            .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        let until = from.as_second() + 70 * DAY;
        let schedule = every(days);
        let interval =
            i64::try_from(days).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        let snapshots: Vec<Timestamp> = schedule
            .snapshot()
            .runs_after(from)
            .take_while(|run| run.as_second() < until)
            .collect();
        prop_assert!(snapshots.len() >= 2, "{:?}", snapshots);
        for pair in snapshots.windows(2) {
            let gap = pair[1].as_second() - pair[0].as_second();
            let anew = jiff::tz::Offset::UTC.to_datetime(pair[1]).day() == 1;
            prop_assert_eq!(gap % DAY, 0, "{:?}", pair);
            prop_assert!(
                gap == interval * DAY || (anew && gap < interval * DAY),
                "{:?} {} days",
                pair,
                days
            );
        }
        let just_before = |run: &Timestamp| {
            Timestamp::from_second(run.as_second() - 1)
                .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))
        };
        let pulls: Vec<i64> = schedule
            .pull()
            .runs_after(just_before(&snapshots[0])?)
            .take(snapshots.len())
            .map(Timestamp::as_second)
            .collect();
        let pulled_after = i64::from(PULLED_AFTER_HOURS) * HOUR;
        let after_each: Vec<i64> = snapshots
            .iter()
            .map(|snapshot| snapshot.as_second() + pulled_after)
            .collect();
        prop_assert_eq!(pulls, after_each);
        for snapshot in &snapshots {
            let thinning = schedule
                .thinning()
                .runs_after(just_before(snapshot)?)
                .next();
            prop_assert_eq!(
                thinning.map(|run| run.as_second() - snapshot.as_second()),
                Some(i64::from(THINNED_AFTER_HOURS) * HOUR)
            );
        }
        let thinnings: Vec<i64> = schedule
            .thinning()
            .runs_after(from)
            .take_while(|run| run.as_second() < until)
            .map(Timestamp::as_second)
            .collect();
        prop_assert!(thinnings.windows(2).all(|pair| pair[1] - pair[0] == DAY));
        Ok(())
    }

    /// An interval a backup is made at: its partitions -- a day, a week,
    /// the days of a month -- and their bounds.
    fn interval() -> impl Strategy<Value = u64> {
        prop_oneof![
            Just(1),
            Just(7),
            Just(2),
            Just(LONGEST_DAYS),
            2..=LONGEST_DAYS
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BACKUP-213. Technique: property. Oracle: invariant
        /// -- over every zone of the tz database and each of the changes of
        /// time it has in 2026, 2027 and 2028 (a 29th of February among its
        /// days), drawn, and every interval: each
        /// time elapses once per its period in elapsed seconds, never
        /// further apart than `backup.every` (a month's last stretch the
        /// shorter, never the longer), the pull and the thinning their
        /// offsets after the snapshot on the days of change too; jiff's
        /// zones only place the window, never compute the runs.
        #[test]
        fn every_time_elapses_once_per_its_period_across_every_zone_s_changes_of_time(
            zone in 0..ZONES.len(),
            year in 2026_i16..=2028,
            nth in 0_usize..4,
            before in 0_i64..=72,
            days in interval(),
        ) {
            holds_around(&ZONES[zone], year, nth, before, days)?;
        }
    }

    /// The expressions the oracle asks systemd of, each with its calendar:
    /// every interval's snapshot and pull, and the thinning.
    fn asked() -> Vec<Calendar> {
        let mut asked: Vec<Calendar> = (1..=LONGEST_DAYS)
            .flat_map(|days| [every(days).snapshot(), every(days).pull()])
            .collect();
        asked.push(every(1).thinning());
        asked
    }

    /// How many of each expression's elapses the oracle compares.
    const ITERATIONS: usize = 8;

    /// What `systemd-analyze calendar` said of each expression it was
    /// asked: its normalised form, and each elapse as the zone shows it and,
    /// where the zone is not UTC, in UTC.
    #[derive(Debug, Default)]
    struct Said {
        normalised: String,
        elapses: Vec<(String, Option<String>)>,
    }

    /// `systemd-analyze calendar`'s answer, an expression's block after
    /// another: each line a field, its name right-aligned before `: `, each
    /// block's first that is always there its normalised form -- the
    /// original form is said only where it differs from it, which no
    /// expression this module writes does.
    fn read_said(answer: &str) -> Vec<Said> {
        let mut said: Vec<Said> = Vec::new();
        for line in answer.lines() {
            let Some((field, value)) = line.trim_start().split_once(": ") else {
                continue;
            };
            match (field, said.last_mut()) {
                ("Normalized form", _) => said.push(Said {
                    normalised: value.to_owned(),
                    elapses: Vec::new(),
                }),
                ("Next elapse", Some(last)) => last.elapses.push((value.to_owned(), None)),
                (iteration, Some(last)) if iteration.starts_with("Iteration #") => {
                    last.elapses.push((value.to_owned(), None));
                }
                ("(in UTC)", Some(last)) => {
                    if let Some(elapse) = last.elapses.last_mut() {
                        elapse.1 = Some(value.to_owned());
                    }
                }
                _ => {}
            }
        }
        said
    }

    /// `systemd-analyze calendar` of the pinned systemd, under `TZ=zone`,
    /// from `base`, of every expression [`asked`] names.
    fn systemd_said(zone: &str, base: Timestamp) -> Vec<Said> {
        let mut command = atomos_testkit::run::pinned("systemd-analyze");
        command
            .env("TZ", zone)
            .env("LC_ALL", "C")
            .arg("calendar")
            .arg(format!("--iterations={ITERATIONS}"))
            .arg(format!("--base-time=@{}", base.as_second()))
            .args(asked().iter().map(Calendar::on_calendar));
        let out = command.output().expect("systemd-analyze runs");
        let answer = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{zone}: {answer}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        read_said(&answer)
    }

    /// Each expression's runs from `base` as this module claims them, each
    /// as systemd shows an elapse in `zone` and in UTC.
    fn claimed(tz: &TimeZone, base: Timestamp) -> Vec<Vec<(String, String)>> {
        asked()
            .into_iter()
            .map(|calendar| {
                calendar
                    .runs_after(base)
                    .take(ITERATIONS)
                    .map(|run| {
                        (
                            run.to_zoned_datetime(tz.clone())
                                .strftime("%a %Y-%m-%d %H:%M:%S %Z")
                                .to_string(),
                            run.strftime("%a %Y-%m-%d %H:%M:%S UTC").to_string(),
                        )
                    })
                    .collect()
            })
            .collect()
    }

    /// An elapse as a zone shows it, its abbreviation in capitals: the C
    /// library says the abbreviation as the zone's file spells it, Guam's
    /// `ChST`, and jiff in capitals, `CHST` -- the same name of the same
    /// offset.
    fn spelled_alike(shown: &str) -> String {
        match shown.rsplit_once(' ') {
            Some((wall, abbreviation)) => format!("{wall} {}", abbreviation.to_ascii_uppercase()),
            None => shown.to_owned(),
        }
    }

    /// Every zone the tz database below `root` holds, by its name: each
    /// file in `TZif` form, but those of `posix/` and `right/`, the second
    /// counting leap seconds, which a machine's zone never does.
    fn zones_below(root: &Path, below: &Path, zones: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(below)
            .expect("the tz database")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path
                .strip_prefix(root)
                .expect("below the root")
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                if !["posix", "right"].contains(&name.as_str()) {
                    zones_below(root, &path, zones);
                }
            } else {
                let data = std::fs::read(&path).expect("a zone's file");
                if data.starts_with(b"TZif") {
                    zones.push((name, data));
                }
            }
        }
    }

    /// Verifies: REQ-BACKUP-213. Technique: differential, metamorphic,
    /// exhaustive. Oracle: reference -- the pinned systemd (decision 0077):
    /// every interval's three times, written as this module writes them,
    /// read by `systemd-analyze calendar` as their normalised form, the
    /// very text the claim `backup:scheduled` looks for (Q-331); and, under
    /// `TZ=` each zone of the pinned tzdata, from three days before each
    /// change of time the zone has in 2026 and 2027 (and from 2026-03-27
    /// where it has none), each expression elapsing at the instants this
    /// module's own claim of its runs names -- the zone's local time and
    /// UTC alike -- so that the instants are the same whatever the
    /// machine's zone. Among them the days norms-r14 measured skipped under
    /// a local time: `Europe/Berlin`'s 2026-03-29, `America/New_York`'s and
    /// `America/Chicago`'s 2026-03-08, `America/Santiago`'s 2026-09-06.
    #[test]
    #[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
    fn systemd_analyze_calendar_elapses_each_time_of_the_schedule_as_it_claims_in_every_zone() {
        let calendars: Vec<Calendar> = (1..=LONGEST_DAYS)
            .flat_map(|days| {
                let schedule = every(days);
                [schedule.snapshot(), schedule.pull(), schedule.thinning()]
            })
            .collect();
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .env("LC_ALL", "C")
            .arg("calendar")
            .args(calendars.iter().map(Calendar::on_calendar))
            .output()
            .expect("systemd-analyze runs");
        let answer = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{answer}");
        let normalised: Vec<String> = read_said(&answer)
            .into_iter()
            .map(|said| said.normalised)
            .collect();
        let written: Vec<String> = calendars.iter().map(Calendar::on_calendar).collect();
        assert_eq!(normalised, written, "{answer}");

        let root = atomos_testkit::oracle::path("/usr/share/zoneinfo");
        let mut zones = Vec::new();
        zones_below(&root, &root, &mut zones);
        let names: Vec<&str> = zones.iter().map(|(name, _)| name.as_str()).collect();
        for named in [
            "Europe/Berlin",
            "America/New_York",
            "America/Chicago",
            "America/Santiago",
        ] {
            assert!(names.contains(&named), "{named} among {names:?}");
        }
        let (start, end) = (at("2026-01-01T00:00:00Z"), at("2028-01-01T00:00:00Z"));
        for (name, data) in &zones {
            let tz = TimeZone::tzif(name, data).expect("a zone in TZif form");
            let mut bases: Vec<Timestamp> = tz
                .following(start)
                .map(|transition| transition.timestamp())
                .take_while(|change| *change < end)
                .map(|change| {
                    Timestamp::from_second(change.as_second() - 3 * DAY).expect("a moment")
                })
                .collect();
            if bases.is_empty() {
                bases.push(at("2026-03-27T00:00:00Z"));
            }
            for base in bases {
                let said = systemd_said(name, base);
                let claimed = claimed(&tz, base);
                assert_eq!(said.len(), claimed.len(), "{name} from {base}");
                for ((said, claimed), calendar) in said.iter().zip(&claimed).zip(asked()) {
                    let shown: Vec<String> = said
                        .elapses
                        .iter()
                        .map(|(local, _)| spelled_alike(local))
                        .collect();
                    let local: Vec<String> = claimed
                        .iter()
                        .map(|(local, _)| spelled_alike(local))
                        .collect();
                    assert_eq!(
                        shown,
                        local,
                        "{name} from {base}: {}",
                        calendar.on_calendar()
                    );
                    for ((_, in_utc), (_, utc)) in said.elapses.iter().zip(claimed) {
                        if let Some(in_utc) = in_utc {
                            assert_eq!(
                                in_utc,
                                utc,
                                "{name} from {base}: {}",
                                calendar.on_calendar()
                            );
                        }
                    }
                }
            }
        }
    }
}
