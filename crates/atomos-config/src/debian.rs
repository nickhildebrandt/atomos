// SPDX-License-Identifier: Apache-2.0

//! The one Debian this atomos builds on (round 15's 3.5, decision 0044):
//! trixie, Debian 13, and no other -- the archive's suites named after it,
//! and an image that says it is another refused. Its point releases are no other
//! Debian. The next is a port of its own, made on a branch, the whole suite
//! green on it and every measurement taken again, and then a new atomos.
//!
//! And when its support ends, as Debian says it: its security team hands it
//! over to Debian's LTS on [`HANDED_OVER`], and LTS ends on [`ENDS`]. From
//! [`WARNED_DAYS`] before each, a build says so -- a pin with no end said
//! would be a trap nobody sees close.

/// The release, by its codename: what the archive's suites are named after.
pub const RELEASE: &str = "trixie";

/// The release's number: what `base-files` writes into [`VERSION_FILE`],
/// with the point release after a dot (`13.8`).
pub const NUMBER: &str = "13";

/// Where `base-files` says which Debian release its packages are. Not
/// `os-release`, which says what the system is: atomos (the identity
/// module, M24.56).
pub const VERSION_FILE: &str = "/etc/debian_version";

/// Whether `said`, what [`VERSION_FILE`] holds, is this release: its
/// [`NUMBER`], alone or with a point release after it, which is no other
/// Debian. Testing and unstable say a codename there (`forky/sid`), and
/// are another.
#[must_use]
pub fn is_this_release(said: &str) -> bool {
    let said = said.trim();
    said.strip_prefix(NUMBER).is_some_and(|point| {
        point.is_empty()
            || point
                .strip_prefix('.')
                .is_some_and(|point| !point.is_empty() && point.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// A day its support changes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Day {
    /// The date, as Debian says it.
    pub date: &'static str,
    /// The seconds since 1970 it begins at.
    pub at: i64,
    /// What happens on it.
    pub what: &'static str,
}

/// Debian releases trixie: the earliest date an image of this atomos can
/// have, as each is built from trixie's archive after it -- the image's
/// date where a build knows no state of the archive to date it by (Q-277).
pub const RELEASED: Day = Day {
    date: "2025-08-09",
    at: 1_754_697_600,
    what: "Debian releases trixie, Debian 13",
};

/// The image's date (Q-244, Q-277): the moment a build stamps for now, its
/// archive's state's -- `moment`, in seconds since 1970 -- or, where the
/// build knows no state, [`RELEASED`], before which no image of this atomos
/// was built. One answer for everything that writes it: the time service's
/// file, which bounds the clock, and the date `/usr/lib/clock-epoch` carries,
/// which PID 1 starts the clock no earlier than.
#[must_use]
pub fn image_date(moment: Option<u64>) -> i64 {
    moment
        .and_then(|moment| i64::try_from(moment).ok())
        .unwrap_or(RELEASED.at)
}

/// Debian's security team hands trixie over to LTS, which covers fewer
/// packages and architectures than the team did (wiki.debian.org/LTS).
pub const HANDED_OVER: Day = Day {
    date: "2028-08-09",
    at: 1_849_392_000,
    what: "Debian's security team hands it over to LTS, which keeps fewer of its packages",
};

/// LTS ends: no more security updates for trixie (wiki.debian.org/LTS).
pub const ENDS: Day = Day {
    date: "2030-06-30",
    at: 1_909_008_000,
    what: "Debian's LTS ends, and with it every security update",
};

/// How many days before each a build begins to say it.
pub const WARNED_DAYS: i64 = 180;

/// What a build at `now`, in seconds since 1970, says of trixie's support:
/// nothing until [`WARNED_DAYS`] before a day, and that day once it is
/// near or past -- the later one first that is.
#[must_use]
pub fn support_said(now: i64) -> Option<String> {
    let warned = WARNED_DAYS * 24 * 60 * 60;
    let day = [ENDS, HANDED_OVER]
        .into_iter()
        .find(|day| now >= day.at - warned)?;
    Some(if now >= day.at {
        format!(
            "this atomos builds on Debian {RELEASE}, and on {} {}: the atomos that builds on \
             the Debian after it is the one to build with",
            day.date,
            past(day.what)
        )
    } else {
        let days = (day.at - now + 24 * 60 * 60 - 1) / (24 * 60 * 60);
        format!(
            "this atomos builds on Debian {RELEASE}, and on {} {}: in {}",
            day.date,
            day.what,
            if days == 1 {
                "a day".to_owned()
            } else {
                format!("{days} days")
            }
        )
    })
}

/// What happened on a day, said once it has.
fn past(what: &str) -> String {
    what.replacen("hands it over", "handed it over", 1)
        .replacen("LTS ends", "LTS ended", 1)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ENDS, HANDED_OVER, NUMBER, RELEASE, WARNED_DAYS, is_this_release, support_said};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: decision 0044, one Debian, its point releases none
        /// other. Technique: property over every point release and every
        /// other number. Oracle: Debian's `debian_version` form, `13.<n>`.
        #[test]
        fn every_point_release_is_this_release_and_no_other_number_is(
            point in 0u32..1000,
            other in (0u32..100).prop_filter("another release", |n| n.to_string() != NUMBER),
        ) {
            let this = format!("{NUMBER}.{point}\n");
            let another = format!("{other}.{point}\n");
            let run_on = format!("{NUMBER}{point}");
            prop_assert!(is_this_release(&this));
            prop_assert!(!is_this_release(&another));
            prop_assert!(!is_this_release(&run_on));
        }
    }

    #[test]
    fn the_release_alone_is_it_and_a_codename_or_nothing_is_another() {
        assert!(is_this_release("13"));
        for another in [
            "",
            "\n",
            "forky/sid",
            "trixie/sid",
            "13.",
            "13.x",
            "13.8.1a",
            "113.1",
        ] {
            assert!(!is_this_release(another), "{another:?}");
        }
    }

    /// The seconds since 1970 a date begins at, UTC, as jiff's calendar
    /// counts them (decision 0107).
    fn at(year: i16, month: i8, day: i8) -> i64 {
        let midnight = jiff::civil::Date::new(year, month, day)
            .expect("a date the calendar has")
            .to_datetime(jiff::civil::Time::midnight());
        jiff::tz::Offset::UTC
            .to_timestamp(midnight)
            .expect("a moment of the calendar's years")
            .as_second()
    }

    #[test]
    fn an_image_is_dated_by_its_archive_s_state_or_by_trixie_s_release() {
        assert_eq!(super::image_date(Some(1_796_774_400)), 1_796_774_400);
        assert_eq!(super::image_date(None), super::RELEASED.at);
        // A moment no clock of this kind can hold is no state at all.
        assert_eq!(super::image_date(Some(u64::MAX)), super::RELEASED.at);
    }

    /// Boundary: the epoch and the day before it, the leap days of the
    /// rules of 4 and 400, and the days Debian's support of trixie ends
    /// on; the oracle is `date -u -d <date> +%s`.
    #[test]
    fn each_day_begins_at_the_seconds_its_date_does() {
        assert_eq!(at(1970, 1, 1), 0);
        assert_eq!(at(1969, 12, 31), -86_400);
        assert_eq!(at(2000, 2, 29), 951_782_400);
        assert_eq!(at(2024, 2, 29), 1_709_164_800);
        assert_eq!(at(2028, 8, 9), HANDED_OVER.at);
        assert_eq!(at(2030, 6, 30), ENDS.at);
        assert_eq!(
            RELEASE,
            crate::accounts::release(),
            "the accounts' lists are trixie's"
        );
    }

    #[test]
    fn a_build_says_the_end_from_half_a_year_before_it_and_after() {
        let day = 24 * 60 * 60;
        assert_eq!(support_said(at(2026, 11, 2)), None);
        assert_eq!(support_said(HANDED_OVER.at - WARNED_DAYS * day - 1), None);
        let said = support_said(HANDED_OVER.at - WARNED_DAYS * day).expect("said");
        assert!(
            said.contains("2028-08-09") && said.contains("in 180 days"),
            "{said}"
        );
        let said = support_said(HANDED_OVER.at + day).expect("said");
        assert!(said.contains("handed it over"), "{said}");
        let said = support_said(ENDS.at - day).expect("said");
        assert!(
            said.contains("2030-06-30") && said.contains("in a day"),
            "{said}"
        );
        let said = support_said(ENDS.at).expect("said");
        assert!(said.contains("LTS ended"), "{said}");
    }
}
