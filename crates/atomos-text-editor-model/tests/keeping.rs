// SPDX-License-Identifier: GPL-3.0-or-later

//! When a document's text is kept: its draft the delay after the first
//! edit no draft holds (the desktop's rulebook, R22.13), its save by itself
//! the delay after the last edit (roadmap M12.22), each timer armed for its
//! wait to the millisecond.
//!
//! The edits and the timers run on a clock of the test's own, moved only
//! by the test, as a main loop runs a timer once its clock reaches the
//! moment it was armed for; nothing waits for time to pass (CONTRIBUTING
//! §5d rule 44).

use std::time::Duration;

use atomos_text_editor_model::keeping::Keeping;
use proptest::prelude::*;

/// R22.13's figure: a draft at most two seconds after an edit; the
/// preferences' default `auto-save-delay`.
const DELAY: Duration = moment(2_000);

/// Which of a document's two timers a timer of the test's loop is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The draft's.
    Draft,
    /// The save by itself's.
    Save,
}

/// A draft written: the moment it was written, and the moments of the
/// edits it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Draft {
    /// When the draft's timer ran.
    at: Duration,
    /// The edits no draft held before it.
    edits: Vec<Duration>,
}

/// A document's text on the test's clock: its two timers, armed as the
/// program arms them, and the main loop that runs them.
#[derive(Debug, Default)]
struct Typing {
    /// The clock, which only the test moves.
    now: Duration,
    /// The draft's timer, its handle the number of the loop's timer.
    draft: Keeping<u64>,
    /// The save by itself's timer.
    save: Keeping<u64>,
    /// The loop's timers armed and not yet run: number, moment, kind.
    timers: Vec<(u64, Duration, Kind)>,
    /// The number the next timer armed takes.
    next: u64,
    /// The edits no draft holds yet.
    unkept: Vec<Duration>,
    /// The drafts written, in their order.
    drafts: Vec<Draft>,
    /// The moments the file was saved at.
    saves: Vec<Duration>,
    /// The waits handed to the timers armed, in their order.
    waits: Vec<Duration>,
}

impl Typing {
    /// The text is edited now: the draft's timer armed where none is, the
    /// save's armed again, the one it replaces removed from the loop.
    fn edit(&mut self) {
        self.unkept.push(self.now);
        let now = self.now;
        let (timers, next, waits) = (&mut self.timers, &mut self.next, &mut self.waits);
        let mut armed = |kind: Kind, wait: Duration| {
            *next += 1;
            timers.push((*next, now.saturating_add(wait), kind));
            waits.push(wait);
            *next
        };
        self.draft
            .arm_from_first_edit(DELAY, |wait| armed(Kind::Draft, wait));
        if let Some(replaced) = self
            .save
            .arm_from_last_edit(DELAY, |wait| armed(Kind::Save, wait))
        {
            self.timers.retain(|(number, _, _)| *number != replaced);
        }
    }

    /// The clock moves on to `moment`, the loop running every timer whose
    /// moment it reaches, at that moment, in their order.
    fn advance_to(&mut self, moment: Duration) {
        while let Some(&(number, at, kind)) = self
            .timers
            .iter()
            .filter(|(_, at, _)| *at <= moment)
            .min_by_key(|(_, at, _)| *at)
        {
            self.timers.retain(|(other, _, _)| *other != number);
            self.now = at;
            match kind {
                Kind::Draft => {
                    assert_eq!(self.draft.take(), Some(number), "the draft's timer ran");
                    self.drafts.push(Draft {
                        at,
                        edits: std::mem::take(&mut self.unkept),
                    });
                }
                Kind::Save => {
                    assert_eq!(self.save.take(), Some(number), "the save's timer ran");
                    self.saves.push(at);
                }
            }
        }
        self.now = moment;
    }
}

/// `milliseconds` as a moment on the test's clock.
const fn moment(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

/// Verifies: R22.13. Technique: boundary, state-transition (no draft
/// due, a draft due, written). Oracle: R22.13's figure, the
/// coordinator's ruling on speed-r11 Q1 (a).
///
/// A draft is written when the clock reaches the delay after the first
/// edit no draft holds, and not a millisecond before; later edits move
/// that moment not, and the draft holds them all.
#[test]
fn a_draft_is_written_the_delay_after_the_first_unkept_edit_and_not_a_step_before() {
    let mut typing = Typing::default();
    typing.edit();
    typing.advance_to(moment(500));
    typing.edit();
    typing.advance_to(moment(1_500));
    typing.edit();
    typing.advance_to(moment(1_999));
    assert_eq!(typing.drafts, []);
    typing.advance_to(moment(2_000));
    assert_eq!(
        typing.drafts,
        [Draft {
            at: moment(2_000),
            edits: vec![moment(0), moment(500), moment(1_500)]
        }]
    );
    // The next edit is the first no draft holds: its draft comes the delay
    // after it.
    typing.advance_to(moment(2_300));
    typing.edit();
    typing.advance_to(moment(4_299));
    assert_eq!(typing.drafts.len(), 1);
    typing.advance_to(moment(4_300));
    assert_eq!(
        typing.drafts.last(),
        Some(&Draft {
            at: moment(4_300),
            edits: vec![moment(2_300)]
        })
    );
}

/// Verifies: R22.13, M12.22. Technique: boundary. Oracle:
/// the specification of "Save Automatically" (the manual's Preferences).
///
/// The file is saved the delay after the last edit, each edit starting
/// the wait again, and not a millisecond before -- on the clock the draft
/// runs on, whose draft came the delay after the first edit.
#[test]
fn the_file_is_saved_the_delay_after_the_last_edit_and_not_a_step_before() {
    let mut typing = Typing::default();
    typing.edit();
    typing.advance_to(moment(1_000));
    typing.edit();
    typing.advance_to(moment(2_999));
    assert_eq!(typing.saves, []);
    assert_eq!(
        typing.drafts,
        [Draft {
            at: moment(2_000),
            edits: vec![moment(0), moment(1_000)]
        }]
    );
    typing.advance_to(moment(3_000));
    assert_eq!(typing.saves, [moment(3_000)]);
    typing.advance_to(moment(10_000));
    assert_eq!(typing.saves, [moment(3_000)], "one save for one pause");
}

/// Verifies: R22.13. Technique: boundary, state-transition over a long
/// run. Oracle: R22.13's figure; the moments worked out by hand: an edit
/// every 120 ms from 0 s to 59.88 s, each draft due 2 s after the first
/// edit after the one before, which comes 40 ms after it, so the drafts
/// come every 2.04 s.
///
/// Typing without a pause is drafted all along, never only once it
/// stops: drafts at 2.00 s, 4.04 s, 6.08 s and on, 30 in all, the last at
/// 61.16 s; every edit is in exactly one, at most 2 s before it was
/// written. The file is saved once, 2 s after the last edit.
#[test]
fn typing_without_a_pause_is_drafted_every_two_seconds_all_along() {
    let mut typing = Typing::default();
    let edits: Vec<Duration> = (0..500).map(|index| moment(index * 120)).collect();
    for &edit in &edits {
        typing.advance_to(edit);
        typing.edit();
    }
    assert_eq!(edits.last(), Some(&moment(59_880)));
    typing.advance_to(moment(61_879));
    assert_eq!(typing.saves, []);
    typing.advance_to(moment(70_000));
    let moments: Vec<Duration> = typing.drafts.iter().map(|draft| draft.at).collect();
    let expected: Vec<Duration> = (0..30).map(|index| moment(2_000 + index * 2_040)).collect();
    assert_eq!(moments, expected);
    assert_eq!(
        moments.get(..3),
        Some(&[moment(2_000), moment(4_040), moment(6_080)][..])
    );
    assert_eq!(moments.last(), Some(&moment(61_160)));
    for draft in &typing.drafts {
        for edit in &draft.edits {
            assert!(
                draft.at.checked_sub(*edit).is_some_and(|age| age <= DELAY),
                "an edit at {edit:?} drafted at {:?}",
                draft.at
            );
        }
    }
    let held: Vec<Duration> = typing
        .drafts
        .iter()
        .flat_map(|draft| draft.edits.iter().copied())
        .collect();
    assert_eq!(held, edits);
    assert_eq!(typing.saves, [moment(61_880)]);
}

/// The waits both timers are handed for `delay`: the draft's, then the
/// save's, each armed where none was.
fn handed(delay: Duration) -> Vec<Duration> {
    let mut handed = Vec::new();
    let mut draft = Keeping::default();
    draft.arm_from_first_edit(delay, |given| handed.push(given));
    let mut save = Keeping::default();
    let replaced = save.arm_from_last_edit(delay, |given| handed.push(given));
    assert_eq!(replaced, None);
    handed
}

/// Verifies: R22.13. Technique: partition, boundary -- a whole
/// number of seconds, a whole number of milliseconds, the largest wait.
/// Oracle: GLib's precise timer's unit, the millisecond; the breaker is
/// the whole-second form, which hands 1 s or 2 s for 1.5 s and whose
/// moment is a whole second's.
///
/// A wait of whole milliseconds is handed as it is, never in whole
/// seconds; the largest wait stays the largest.
#[test]
fn a_timer_is_armed_to_the_millisecond_never_in_whole_seconds() {
    for delay in [DELAY, moment(1_500)] {
        assert_eq!(handed(delay), [delay, delay], "{delay:?}");
    }
    assert_eq!(handed(Duration::MAX), [Duration::MAX, Duration::MAX]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R22.13. Technique: property, over waits of any seconds
    /// and any nanoseconds. Oracle: GLib's precise timer's unit, the
    /// millisecond.
    ///
    /// Each timer is handed its wait rounded up to the millisecond, so
    /// that it never runs before its moment and at most a millisecond
    /// after it: a whole number of milliseconds, at least the wait, and
    /// less than the wait and a millisecond.
    #[test]
    fn a_timer_is_handed_its_wait_rounded_up_to_the_millisecond(
        seconds in 0_u64..=300,
        nanoseconds in 0_u32..1_000_000_000,
    ) {
        let delay = Duration::new(seconds, nanoseconds);
        let waits = handed(delay);
        prop_assert_eq!(waits.len(), 2);
        for wait in waits {
            prop_assert_eq!(wait.subsec_nanos() % 1_000_000, 0, "{:?} for {:?}", wait, delay);
            prop_assert!(wait >= delay, "{:?} for {:?}", wait, delay);
            prop_assert!(wait < delay.saturating_add(moment(1)), "{:?} for {:?}", wait, delay);
        }
    }
}

/// Verifies: R22.13. Technique: state-transition, every pair of
/// transitions (none armed, armed; an edit, a take). Oracle: the
/// specification.
///
/// A timer taken -- it ran, or the program removed it -- is gone: there is
/// none to take again, none was there to take before the first edit, and
/// the next edit arms one anew, for the draft as for the save.
#[test]
fn a_timer_taken_is_armed_anew_by_the_next_edit() {
    let mut draft = Keeping::default();
    assert_eq!(draft.take(), None);
    draft.arm_from_first_edit(DELAY, |_| 1);
    draft.arm_from_first_edit(DELAY, |_| 2);
    assert_eq!(draft.take(), Some(1));
    assert_eq!(draft.take(), None);
    draft.arm_from_first_edit(DELAY, |_| 3);
    assert_eq!(draft.take(), Some(3));
    let mut save = Keeping::default();
    assert_eq!(save.take(), None);
    assert_eq!(save.arm_from_last_edit(DELAY, |_| 1), None);
    assert_eq!(save.arm_from_last_edit(DELAY, |_| 2), Some(1));
    assert_eq!(save.take(), Some(2));
    assert_eq!(save.take(), None);
    assert_eq!(save.arm_from_last_edit(DELAY, |_| 3), None);
    assert_eq!(save.take(), Some(3));
}
