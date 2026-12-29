// SPDX-License-Identifier: Apache-2.0

//! chromestatus.com's schedule of Chrome's milestones
//! (`/api/v0/channels?start=<m>&end=<m>`): the day each milestone it
//! answers for reaches the stable channel (`stable_date`) -- a day to come
//! for a milestone not yet stable, as the schedule plans it.

use std::collections::BTreeMap;

use jiff::civil::Date;
use serde::Deserialize;

use super::{Unreadable, answer, day_of};

/// A milestone's schedule, the field read.
#[derive(Deserialize)]
struct Milestone {
    stable_date: String,
}

/// The day each milestone chromestatus's answer `bytes` schedules reaches
/// the stable channel, by milestone.
///
/// # Errors
///
/// [`Unreadable`]: no answer of chromestatus's, no schedule, a milestone
/// that is no number or a stable day that is none.
pub fn read(bytes: &[u8]) -> Result<BTreeMap<u32, Date>, Unreadable> {
    let answer: BTreeMap<String, Milestone> = answer(bytes, true)?;
    answer
        .into_iter()
        .map(|(milestone, scheduled)| {
            Ok((
                milestone
                    .parse()
                    .map_err(|_| Unreadable::Field("milestone"))?,
                day_of(&scheduled.stable_date, "stable_date")?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! The schedules chromestatus served on 2026-12-29, whole: milestones
    //! 124 and 125, stable since April and May 2024; 170, planned for May
    //! 2027. The oracle is Chromium's published schedule, which gives the
    //! same days (chromiumdash's, read that day too).

    use jiff::civil::date;

    use super::read;

    const PAST: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-channels-124-125.json");
    const COMING: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-channels-170.json");

    /// Verifies: REQ-DEP-281.
    /// Technique: partition over recorded answers -- two milestones past, one
    /// to come; partition -- a milestone that is no number, a stable day that
    /// is none, a schedule without one.
    #[test]
    fn each_milestone_is_read_with_the_day_it_reaches_stable() {
        assert_eq!(
            read(PAST.as_bytes()),
            Ok([(124, date(2024, 4, 16)), (125, date(2024, 5, 14))].into())
        );
        assert_eq!(
            read(COMING.as_bytes()),
            Ok([(170, date(2027, 5, 25))].into())
        );
        assert!(read(COMING.replace("\"170\"", "\"next\"").as_bytes()).is_err());
        assert!(
            read(
                COMING
                    .replace(
                        "\"stable_date\": \"2027-05-25T00:00:00\"",
                        "\"stable_date\": \"later\""
                    )
                    .as_bytes()
            )
            .is_err()
        );
        assert!(read(b")]}'\n{\"170\": {}}").is_err());
    }
}
