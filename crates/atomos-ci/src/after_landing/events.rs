// SPDX-License-Identifier: Apache-2.0

//! The levels that moved, found over develop's record as a run of the
//! `after-landing` tier adds its rows (study qualityconcept §7.2 item 2, strand
//! E's "E2"): the judge passes a run whose level moved -- three agreeing
//! runs are the test's new level, whatever its factor -- and since
//! D-20261226-1633 a test slower by time alone stops no landing, so the
//! move is written down here, where it is said to the duty, instead.
//!
//! A move is the judge's own rule read both ways ([`level_moved`]): up,
//! an event `slower`; down, an event `gain`, said as one. It is written
//! once, with the run whose three first agree, never again while the
//! level settles; and never on a machine with fewer than
//! [`crate::judge::FEWEST`] runs of it before the three. Each event names
//! the trees between which it happened: the last run at the old level and
//! the first at the new, the range the one bisect engine searches
//! ([`super::bisect`]). Each needs a mend, a revert or a row of the
//! accepted list within its deadline (03-acceptedlist).

use std::collections::BTreeMap;

use super::record::{Event, TestRow};
use crate::judge::{UNSAID_SPREAD, level_moved};

/// The kind of an event whose level rose.
pub const SLOWER: &str = "slower";

/// The kind of an event whose level fell.
pub const GAIN: &str = "gain";

/// The events `rows` -- develop's record of one host's runs with this
/// run's rows last -- hold for the run of `tree`, found `when`, in `tier`:
/// each timed name of the run whose level moved with it, and had not
/// moved with the run before.
#[must_use]
pub fn found(rows: &[TestRow], tree: &str, tier: &str, when: u64) -> Vec<Event> {
    let mut series: BTreeMap<(&str, &str), Vec<&TestRow>> = BTreeMap::new();
    for row in rows.iter().filter(|row| row.seconds.is_some()) {
        series
            .entry((row.test.as_str(), row.host.as_str()))
            .or_default()
            .push(row);
    }
    let mut events = Vec::new();
    for ((name, host), mut runs) in series {
        runs.sort_by_key(|row| row.when);
        if runs.last().is_none_or(|last| last.tree != tree) {
            continue;
        }
        let seconds: Vec<f64> = runs.iter().filter_map(|row| row.seconds).collect();
        let Some(moved) = level_moved(&seconds, UNSAID_SPREAD) else {
            continue;
        };
        if level_moved(&seconds[..seconds.len() - 1], UNSAID_SPREAD).is_some() {
            continue;
        }
        let first = runs.len() - 3;
        events.push(Event {
            when,
            kind: if moved.new > moved.old { SLOWER } else { GAIN }.to_owned(),
            name: name.to_owned(),
            host: host.to_owned(),
            tier: tier.to_owned(),
            old: moved.old,
            new: moved.new,
            from: runs[first - 1].tree.clone(),
            to: runs[first].tree.clone(),
        });
    }
    events
}

#[cfg(test)]
mod tests {
    use super::{GAIN, SLOWER, found};
    use crate::after_landing::record::{Event, TestRow};

    /// The timed rows of `name` on `host`, one a tree `t<index>`, of
    /// `seconds` each.
    fn series(name: &str, host: &str, seconds: &[f64]) -> Vec<TestRow> {
        seconds
            .iter()
            .enumerate()
            .map(|(index, seconds)| TestRow {
                tree: format!("t{index}"),
                test: name.to_owned(),
                outcome: "ok".to_owned(),
                signature: None,
                seconds: Some(*seconds),
                level: None,
                when: 100 + index as u64,
                host: host.to_owned(),
            })
            .collect()
    }

    /// The event kinds and ranges `seconds` makes with its last run.
    fn moved(seconds: &[f64]) -> Vec<(String, String, String)> {
        let last = format!("t{}", seconds.len() - 1);
        found(
            &series("affected", "build5", seconds),
            &last,
            "after-landing",
            9,
        )
        .into_iter()
        .map(|event| (event.kind, event.from, event.to))
        .collect()
    }

    const LEVEL: [f64; 6] = [10.0, 10.2, 9.9, 10.1, 10.0, 9.8];

    /// Verifies: the study qualityconcept's E2 (strand E §6.3) -- a level
    /// that moved is an event, up a `slower`, down a `gain`, once, with
    /// the range between the last run at the old level and the first at
    /// the new; none on a machine new to the test. Technique: decision
    /// table over the levels -- three above, three below, two above and
    /// one at the level, three above but not agreeing, too few runs
    /// before, and the run after the move. Oracle: the judge's rule of a
    /// moved level (decision 0358 rule 3), and the study's form.
    #[test]
    fn a_level_that_moved_is_one_event_with_its_range() {
        let with = |latest: &[f64]| [&LEVEL[..], latest].concat();
        // Breaker: three slower runs that agree make an event.
        assert_eq!(
            moved(&with(&[30.0, 31.0, 30.5])),
            [(SLOWER.to_owned(), "t5".to_owned(), "t6".to_owned())]
        );
        assert_eq!(
            moved(&with(&[3.0, 3.1, 3.05])),
            [(GAIN.to_owned(), "t5".to_owned(), "t6".to_owned())]
        );
        // Two slower and one at the level: no move.
        assert_eq!(
            moved(&with(&[30.0, 31.0, 10.0])),
            Vec::<(String, String, String)>::new()
        );
        // Three slower that do not agree.
        assert_eq!(
            moved(&with(&[20.0, 200.0, 2000.0])),
            Vec::<(String, String, String)>::new()
        );
        // A machine new to it: four runs before the three.
        assert_eq!(
            moved(&[10.0, 10.1, 9.9, 10.0, 30.0, 31.0, 30.5]),
            Vec::<(String, String, String)>::new()
        );
        // The run after the move adds no second event.
        assert_eq!(
            moved(&with(&[30.0, 31.0, 30.5, 30.8])),
            Vec::<(String, String, String)>::new()
        );
        // Within its spread: no move.
        assert_eq!(
            moved(&with(&[10.1, 10.0, 9.9])),
            Vec::<(String, String, String)>::new()
        );
    }

    /// Verifies: an event is a host's and a name's, and only a name the
    /// run timed is judged. Technique: partition by host and by run.
    /// Oracle: decision 0358 rule 3 (a level is a host's and a tier's).
    #[test]
    fn a_move_is_judged_per_host_and_only_for_the_run_s_own_names() {
        let mut rows = series(
            "affected",
            "build5",
            &[10.0, 10.2, 9.9, 10.1, 10.0, 30.0, 31.0],
        );
        // The third slower run on another host: its level holds there.
        let mut elsewhere = series("affected", "build6", &LEVEL);
        let mut third = elsewhere[0].clone();
        third.tree = "t7".to_owned();
        third.seconds = Some(30.5);
        third.when = 200;
        elsewhere.push(third.clone());
        rows.extend(elsewhere);
        assert_eq!(found(&rows, "t7", "after-landing", 9), Vec::<Event>::new());
        // On its own host it moves.
        third.host = "build5".to_owned();
        rows.push(third);
        let events = found(&rows, "t7", "after-landing", 9);
        assert_eq!(events.len(), 1);
        assert_eq!(
            (
                events[0].host.as_str(),
                events[0].from.as_str(),
                events[0].to.as_str()
            ),
            ("build5", "t4", "t5")
        );
        assert!(events[0].factor() > 2.9 && events[0].factor() < 3.2);
        // A run of another tree judges nothing of it.
        assert_eq!(found(&rows, "t9", "after-landing", 9), Vec::<Event>::new());
    }
}
