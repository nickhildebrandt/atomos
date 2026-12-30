// SPDX-License-Identifier: Apache-2.0

//! The steerer's own hold of a time to be kept, and the cap of what it
//! keeps (decision 0207, amended 2026-12-30): an hour of the boot's time
//! (`CLOCK_BOOTTIME`) since the steerer's start, its last step or raise and
//! the last request that found the kernel's mark gone -- a day for the
//! boot's first time kept after a step far ahead -- and within one boot no
//! time further on than where the keeping went on from, the boot's time
//! since and the most slew in it. The steerer ([`super::Steerer`]) keeps
//! the state; these are its rules, and the property that holds it to them.

use super::{Moment, NANOSECONDS, Refusal};

/// The boot's time a clock slews by one more nanosecond in at most, at
/// [`MOST_FREQUENCY`](super::MOST_FREQUENCY): 2000, five hundred parts
/// per million. Room, as the kernel slews the boot's time with the wall
/// clock (decision 0207, *The cap*).
const SLEWED_ONCE_IN: i64 = 2_000;

/// What the cap allows beyond the boot's time and the most slew, in
/// nanoseconds: a leap second deleted, the phase the kernel's own
/// discipline may still have slewed before the controller released it
/// (`MAXPHASE`, half a second), and the whole second a time kept is
/// written in.
const CAP_MARGIN: i64 = 3 * NANOSECONDS;

/// How long a time to be kept waits for the steerer's hold, as the boot
/// stands (decision 0207, amended 2026-12-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum First {
    /// No time kept this boot, and no step or raise far ahead: an hour.
    Hour,
    /// No time kept this boot after a step or raise far ahead: a day.
    Day,
    /// A time kept this boot: an hour, whatever moved the clock.
    Kept,
}

/// The steerer's own hold of a time to be kept (decision 0207, amended
/// 2026-12-30), on the boot's time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Hold {
    /// When it began, in nanoseconds of the boot's time: the first
    /// request, the last step or raise, or the last request that found the
    /// kernel's mark gone.
    pub(super) since: i64,
    /// The value a time kept goes on from, nanoseconds since 1970, and the
    /// boot's time it was read at: the clock as the hold began, or the
    /// time kept last this boot.
    pub(super) from: (i64, i64),
}

/// The figures of a time refused beyond the cap
/// ([`Refusal::BeyondTheCap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capped {
    /// What the clock read.
    pub reads: Moment,
    /// The value the boot's keeping went on from.
    pub from: Moment,
    /// The boot's time passed since, in nanoseconds.
    pub passed: i64,
    /// The latest the clock could read by them: `from`, the time passed,
    /// the most slew in it, and three seconds besides -- a leap second
    /// deleted, the phase the kernel's own discipline slewed, the whole
    /// second a time is kept in.
    pub most: Moment,
}

/// Whether `hold` has passed at the boot's time `boot`: an hour,
/// [`crate::vouched::HELD`], of the boot's time since the steerer's first
/// request, its last step or raise and the last request that found the
/// kernel's mark gone -- or a day, [`crate::vouched::KEPT_EVERY`], where
/// the time is the boot's first `far`, after a step or raise more than a
/// day past what the boot began from.
pub(super) const fn held(hold: Hold, far: bool, boot: i64) -> Result<(), Refusal> {
    let seconds = if far {
        crate::vouched::KEPT_EVERY
    } else {
        crate::vouched::HELD
    };
    if boot.saturating_sub(hold.since) < seconds.saturating_mul(NANOSECONDS) {
        return Err(Refusal::Unheld);
    }
    Ok(())
}

/// Whether `now` lies within the cap at the boot's time `boot`: no further
/// on than the value `hold` goes on from, the boot's time passed since, the
/// most slew in it at [`MOST_FREQUENCY`](super::MOST_FREQUENCY), and
/// [`CAP_MARGIN`] -- or, where it lies further on, moved by something
/// other than the steerer, which steps it only before the hold, the
/// figures.
pub(super) const fn capped(now: Moment, hold: Hold, boot: i64) -> Result<(), Capped> {
    let (from, at) = hold.from;
    let passed = boot.saturating_sub(at);
    let most = from
        .saturating_add(passed)
        .saturating_add(passed / SLEWED_ONCE_IN + 1)
        .saturating_add(CAP_MARGIN);
    if now.nanoseconds_since_1970() <= most {
        return Ok(());
    }
    Err(Capped {
        reads: now,
        from: Moment::of_nanoseconds_since_1970(from),
        passed,
        most: Moment::of_nanoseconds_since_1970(most),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, prop_assert_eq, prop_oneof, proptest};

    use crate::steering::tests::{DAY, EPOCH, HOUR, Kept, TODAY, keeping, steerer};
    use crate::steering::{
        Kernel, Leap, MOST_FREQUENCY, Moment, NANOSECONDS, Refusal, Reply, Request,
    };

    /// One request as the steerer answered it, as the hold's and the cap's
    /// oracle reads it back: the boot's time and the wall clock as it
    /// came, whether the kernel marked the clock synchronised then, the
    /// reply, and the count written into the record, where one was.
    #[derive(Debug, Clone, Copy)]
    struct Asked {
        boot: i64,
        wall: i64,
        marked: bool,
        request: Request,
        reply: Reply,
        written: Option<i64>,
    }

    /// The first time in `log` -- a steerer's, whose record held `held` as
    /// it started -- kept before its hold passed or beyond its cap, as
    /// decision 0207 sets them, said: none where every one was kept in
    /// turn.
    fn kept_out_of_turn(log: &[Asked], held: Option<i64>) -> Option<String> {
        let first = log.first()?;
        let began_from = held.map_or(first.wall.div_euclid(NANOSECONDS), |held| {
            held.max(first.wall.div_euclid(NANOSECONDS))
        });
        let mut since = first.boot;
        let mut from = (first.wall, first.boot);
        let (mut far, mut kept) = (false, false);
        for asked in log {
            if !asked.marked {
                (since, from) = (asked.boot, (asked.wall, asked.boot));
            }
            if let (Request::Step(_) | Request::Raise { .. }, Reply::Applied(after)) =
                (asked.request, asked.reply)
            {
                let at = after.nanoseconds_since_1970();
                (since, from) = (asked.boot, (at, asked.boot));
                far |= after.seconds > began_from + DAY;
            }
            let Some(count) = asked.written else {
                continue;
            };
            let needed = if far && !kept { DAY } else { HOUR };
            let holding = asked.boot - since;
            if holding < needed * NANOSECONDS {
                return Some(format!(
                    "{count} kept {holding} ns into a hold of {needed} s: {asked:?}"
                ));
            }
            let passed = asked.boot - from.1;
            let most = from.0 + passed + passed / 2_000 + 1 + 3 * NANOSECONDS;
            if count * NANOSECONDS > most {
                return Some(format!("{count} kept beyond the cap {most}: {asked:?}"));
            }
            kept = true;
            from = (count * NANOSECONDS, asked.boot);
        }
        None
    }

    /// What happens to the steerer and its kernel, one at a time.
    #[derive(Debug, Clone, Copy)]
    enum Event {
        /// A request answered.
        Asked(Request),
        /// The boot's time and the wall clock passing together, seconds.
        Passing(i64),
        /// The boot's time passing alone, seconds: the machine paused.
        Paused(i64),
        /// The wall clock moved by something other than the steerer,
        /// seconds, its mark kept: stepped and marked again outside it
        /// between two of its requests, by another holder of
        /// `CAP_SYS_TIME`.
        Moved(i64),
        /// The kernel's mark taken away by something other than the
        /// steerer.
        Unmarked,
    }

    /// A step of `seconds` asked.
    const fn stepped(seconds: i64) -> Event {
        Event::Asked(Request::Step(seconds * NANOSECONDS))
    }

    fn event() -> impl Strategy<Value = Event> {
        prop_oneof![
            4 => Just(Event::Asked(Request::Vouch)),
            2 => Just(Event::Asked(Request::Leap(Leap::None))),
            1 => Just(Event::Asked(Request::Leap(Leap::Unsynchronised))),
            1 => Just(Event::Asked(Request::Frequency(MOST_FREQUENCY))),
            // Back an hour to ahead two days, and up to a year ahead.
            2 => (-HOUR..2 * DAY).prop_map(stepped),
            1 => (0..365 * DAY).prop_map(stepped),
            1 => (0..3 * DAY).prop_map(|seconds| Event::Asked(Request::Raise {
                to: Moment::whole(TODAY + seconds),
            })),
            4 => (0..2 * HOUR).prop_map(Event::Passing),
            2 => (0..2 * DAY).prop_map(Event::Passing),
            1 => (0..2 * DAY).prop_map(Event::Paused),
            1 => (-DAY..30 * DAY).prop_map(Event::Moved),
            1 => Just(Event::Unmarked),
        ]
    }

    /// `events` made of a steerer whose record holds `held`, marked
    /// synchronised from the start where `marked`: what it was asked and
    /// did.
    fn asked_of(events: &[Event], held: Option<i64>, marked: bool) -> Vec<Asked> {
        let kept = Kept::default();
        let mut steerer = keeping(&kept, held);
        steerer.kernel.leap = marked.then_some(Leap::None);
        let mut log = Vec::new();
        for event in events {
            match *event {
                Event::Asked(request) => {
                    let boot = steerer.kernel.boot;
                    let wall = steerer.kernel.wall;
                    let marked = steerer.kernel.marked_synchronised() == Ok(true);
                    let asked = kept.0.lock().expect("the record").asked;
                    let reply = steerer.answer(request);
                    let writes = kept.0.lock().expect("the record");
                    let written = (writes.asked > asked)
                        .then(|| writes.written.last().copied().unwrap_or(0).cast_signed());
                    drop(writes);
                    log.push(Asked {
                        boot,
                        wall,
                        marked,
                        request,
                        reply,
                        written,
                    });
                }
                Event::Passing(seconds) => {
                    steerer.kernel.wall += seconds * NANOSECONDS;
                    steerer.kernel.boot += seconds * NANOSECONDS;
                }
                Event::Paused(seconds) => steerer.kernel.boot += seconds * NANOSECONDS,
                Event::Moved(seconds) => steerer.kernel.wall += seconds * NANOSECONDS,
                Event::Unmarked => steerer.kernel.leap = Some(Leap::Unsynchronised),
            }
        }
        log
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-260, REQ-TIME-261. Technique: property,
        /// state-transition -- any order of steps, raises, marks,
        /// requests, the boot's time and the clock moved by another.
        /// Oracle: model ([`kept_out_of_turn`], decision 0207 as amended
        /// 2026-12-30): no time is kept before the steerer's own hold
        /// passed, nor beyond the cap.
        #[test]
        fn no_time_is_kept_before_the_steerer_s_hold_or_beyond_its_cap(
            marked in proptest::bool::ANY,
            held in proptest::option::of(EPOCH - DAY..TODAY + DAY),
            events in proptest::collection::vec(event(), 0..60),
        ) {
            let log = asked_of(&events, held, marked);
            prop_assert_eq!(kept_out_of_turn(&log, held), None);
        }
    }

    /// Verifies: REQ-TIME-260, REQ-TIME-261. Technique: scenario -- the
    /// property's ways that keep a time: marked from the start, a small
    /// step, a step far ahead. Oracle: specification: the hold and the cap
    /// let a true clock's time be kept -- the property above holds of a
    /// steerer that keeps, not only of one that refuses everything -- and
    /// the model finds each keeping in turn.
    #[test]
    fn a_time_held_and_within_the_cap_is_kept_and_found_in_turn() {
        let vouch = Event::Asked(Request::Vouch);
        let mark = Event::Asked(Request::Leap(Leap::None));
        for (events, marked, writes) in [
            (vec![vouch, Event::Passing(HOUR), vouch], true, 1),
            (
                vec![
                    stepped(10),
                    mark,
                    Event::Passing(HOUR),
                    vouch,
                    Event::Passing(DAY),
                    vouch,
                ],
                false,
                2,
            ),
            (
                vec![
                    stepped(2 * DAY),
                    mark,
                    Event::Passing(HOUR),
                    vouch,
                    Event::Passing(DAY - HOUR),
                    vouch,
                ],
                false,
                1,
            ),
        ] {
            let held = Some(TODAY - DAY);
            let log = asked_of(&events, held, marked);
            assert_eq!(
                log.iter().filter(|asked| asked.written.is_some()).count(),
                writes,
                "{log:?}"
            );
            assert_eq!(kept_out_of_turn(&log, held), None);
        }
    }

    /// Verifies: REQ-TIME-260. Technique: fault-injection -- the breaker:
    /// a steerer that took the hold from the request, keeping the time it
    /// was asked to at once. Oracle: the property's model refuses that
    /// keeping, and the steerer refuses the same requests.
    #[test]
    fn a_hold_taken_from_the_request_is_caught_and_refused() {
        // A synchronising process taken over: a step ahead, the mark, and
        // the keeping asked at once, as though its hour had passed.
        let requests = [
            Request::Step(4 * 365 * DAY * NANOSECONDS),
            Request::Leap(Leap::None),
            Request::Vouch,
        ];
        let landing = TODAY + 4 * 365 * DAY;
        let trusting = [
            (
                requests[0],
                Reply::Applied(Moment::whole(landing)),
                false,
                None,
            ),
            (
                requests[1],
                Reply::Applied(Moment::whole(landing)),
                false,
                None,
            ),
            (
                requests[2],
                Reply::Applied(Moment::whole(landing)),
                true,
                Some(landing),
            ),
        ]
        .map(|(request, reply, marked, written)| Asked {
            boot: HOUR * NANOSECONDS,
            wall: TODAY * NANOSECONDS,
            marked,
            request,
            reply,
            written,
        });
        let caught = kept_out_of_turn(&trusting, None).expect("the breaker caught");
        assert!(caught.contains("into a hold of 86400 s"), "{caught}");
        let kept = Kept::default();
        let mut steerer = keeping(&kept, None);
        let replies = requests.map(|request| steerer.answer(request));
        assert_eq!(replies[2], Reply::Refused(Refusal::Unheld));
        // An hour on is not enough after a step more than a day ahead: a
        // day is.
        steerer.kernel.boot += HOUR * NANOSECONDS;
        steerer.kernel.wall += HOUR * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::Unheld)
        );
        steerer.kernel.boot += (DAY - HOUR) * NANOSECONDS;
        steerer.kernel.wall += (DAY - HOUR) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Applied(Moment::whole(landing + DAY))
        );
        assert_eq!(kept.0.lock().expect("the record").asked, 1);
    }

    /// Verifies: REQ-TIME-261. Technique: fault-injection -- the breaker:
    /// a clock moved ahead after the hold by something other than a step
    /// of the steerer's, its mark kept. Oracle: the property's model
    /// refuses keeping it, and the steerer refuses it with the figures,
    /// handed out once.
    #[test]
    fn a_clock_moved_without_a_step_is_caught_beyond_the_cap() {
        let jumped = [
            (
                Request::Floor,
                Reply::Applied(Moment::whole(EPOCH)),
                0,
                TODAY,
                None,
            ),
            (
                Request::Vouch,
                Reply::Applied(Moment::whole(TODAY + 10 * DAY)),
                HOUR,
                TODAY + 10 * DAY,
                Some(TODAY + 10 * DAY),
            ),
        ]
        .map(|(request, reply, boot, wall, written)| Asked {
            boot: boot * NANOSECONDS,
            wall: wall * NANOSECONDS,
            marked: true,
            request,
            reply,
            written,
        });
        let caught = kept_out_of_turn(&jumped, None).expect("the breaker caught");
        assert!(caught.contains("beyond the cap"), "{caught}");
        let kept = Kept::default();
        let mut steerer = keeping(&kept, None);
        steerer.kernel.leap = Some(Leap::None);
        assert!(matches!(steerer.answer(Request::Floor), Reply::Applied(_)));
        steerer.kernel.boot += HOUR * NANOSECONDS;
        steerer.kernel.wall += 10 * DAY * NANOSECONDS;
        for _ in 0..2 {
            assert_eq!(
                steerer.answer(Request::Vouch),
                Reply::Refused(Refusal::BeyondTheCap)
            );
        }
        // Handed out to be said once, with what the clock read, what the
        // keeping went on from, the boot's time since and the most it
        // allowed: that hour, 1.8 s of slew and a nanosecond, three
        // seconds.
        assert_eq!(
            steerer.capped_unsaid(),
            Some(super::Capped {
                reads: Moment::whole(TODAY + 10 * DAY),
                from: Moment::whole(TODAY),
                passed: HOUR * NANOSECONDS,
                most: Moment::of_nanoseconds_since_1970(
                    (TODAY + HOUR + 3) * NANOSECONDS + 1_800_000_001
                ),
            })
        );
        assert_eq!(steerer.capped_unsaid(), None);
        assert_eq!(kept.0.lock().expect("the record").asked, 0);
        // The clock moved only by the boot's time and the most slew: kept.
        let mut slewed = keeping(&Kept::default(), None);
        slewed.kernel.leap = Some(Leap::None);
        assert!(matches!(slewed.answer(Request::Floor), Reply::Applied(_)));
        slewed.kernel.boot += HOUR * NANOSECONDS;
        slewed.kernel.wall += (HOUR + 4) * NANOSECONDS;
        assert_eq!(
            slewed.answer(Request::Vouch),
            Reply::Applied(Moment::whole(TODAY + HOUR + 4))
        );
        assert_eq!(slewed.capped_unsaid(), None);
    }

    /// Verifies: REQ-TIME-260. Technique: state-transition, boundary --
    /// the mark lost between two requests, a step within a day of the
    /// record and past it, and a boot's time the kernel will not say.
    /// Oracle: specification (decision 0207 as amended 2026-12-30).
    #[test]
    fn the_hold_begins_anew_at_a_mark_lost_and_lasts_a_day_after_a_step_far_ahead() {
        // Marked from the start: an hour of the boot's time holds it.
        let mut marked = keeping(&Kept::default(), None);
        marked.kernel.leap = Some(Leap::None);
        assert!(matches!(marked.answer(Request::Floor), Reply::Applied(_)));
        marked.kernel.boot += (HOUR / 2) * NANOSECONDS;
        // A request that finds the mark gone begins the hold anew, though
        // it is marked again by the time of the keeping.
        marked.kernel.leap = Some(Leap::Unsynchronised);
        assert!(matches!(marked.answer(Request::Floor), Reply::Applied(_)));
        marked.kernel.leap = Some(Leap::None);
        marked.kernel.boot += (HOUR / 2) * NANOSECONDS;
        assert_eq!(
            marked.answer(Request::Vouch),
            Reply::Refused(Refusal::Unheld)
        );
        marked.kernel.boot += (HOUR / 2) * NANOSECONDS;
        assert!(matches!(marked.answer(Request::Vouch), Reply::Applied(_)));
        // A step more than a day past the clock the boot began with, but
        // within a day of the record, is held an hour; a day on exactly,
        // an hour; past both, a day.
        for (held, step, hold) in [
            (Some(TODAY + 1), DAY + 1, HOUR),
            (None, DAY, HOUR),
            (None, DAY + 1, DAY),
            (Some(TODAY - DAY), DAY + 1, DAY),
        ] {
            let mut steerer = keeping(&Kept::default(), held);
            assert!(matches!(
                steerer.answer(Request::Step(step * NANOSECONDS)),
                Reply::Applied(_)
            ));
            assert!(matches!(
                steerer.answer(Request::Leap(Leap::None)),
                Reply::Applied(_)
            ));
            steerer.kernel.boot += (hold - 1) * NANOSECONDS;
            steerer.kernel.wall += (hold - 1) * NANOSECONDS;
            assert_eq!(
                steerer.answer(Request::Vouch),
                Reply::Refused(Refusal::Unheld),
                "{held:?} {step}"
            );
            steerer.kernel.boot += NANOSECONDS;
            steerer.kernel.wall += NANOSECONDS;
            assert!(
                matches!(steerer.answer(Request::Vouch), Reply::Applied(_)),
                "{held:?} {step}"
            );
        }
        // A boot's time the kernel will not say refuses the request, as a
        // wall clock it will not say does; a mark it will not say after the
        // first request refuses the keeping, and begins the hold anew.
        let mut steerer = steerer();
        steerer.kernel.leap = Some(Leap::None);
        steerer.kernel.unbooted = Some(22);
        assert_eq!(
            steerer.answer(Request::Floor),
            Reply::Refused(Refusal::Kernel(22))
        );
        steerer.kernel.unbooted = None;
        assert!(matches!(steerer.answer(Request::Floor), Reply::Applied(_)));
        steerer.kernel.unsaid = Some(5);
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::Kernel(5))
        );
    }
}
