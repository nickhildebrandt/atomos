// SPDX-License-Identifier: Apache-2.0

//! The driver's one reading of the calendar: the day of the run, UTC, from
//! the system's clock. Every judgement that compares a day with the run's
//! takes it from here and is handed it as a value, so that its tests set
//! the day and no second clock disagrees with the first (decision 0412
//! point 6: where the calendar judges is named, and a block's stages judge
//! only what the tree says).

use atomos_conformance::Day;

/// The day now, UTC; the day of 1970-01-01 where the system's clock stands
/// before it.
#[must_use]
pub fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_seconds(i64::try_from(seconds).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Day;

    /// Verifies: REQ-CI-6170. Technique: oracle comparison against the
    /// system's clock read beside it. Oracle: the system's clock -- the day
    /// is the one its seconds since the epoch fall on, UTC.
    #[test]
    fn the_day_is_the_system_clock_s_in_utc() {
        let before = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let today = super::today();
        let after = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let day = |seconds: u64| Day::from_unix_seconds(i64::try_from(seconds).expect("in range"));
        assert!(day(before) <= today && today <= day(after), "{today}");
    }
}
