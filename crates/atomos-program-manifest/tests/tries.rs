// SPDX-License-Identifier: Apache-2.0

//! How a start that never comes up is tried ([`Tries`]), held to systemd's
//! start limit as systemd counts it: every try of a start that hangs falls
//! into the window its tries make, so that the start after them is refused
//! and the unit fails for good -- whenever the hang begins, whatever starts
//! came before it, and however long the kernel holds a try's processes past
//! its kill, up to three of the unit's stop timeouts.

use std::time::Duration;

use atomos_program_manifest::{BETWEEN_TRIES, STOP_DEFAULT, Stopped, Tries};
use proptest::prelude::*;

/// systemd's start limit of a unit (`src/basic/ratelimit.c`,
/// `ratelimit_below`, systemd 257): a window that begins at the first start
/// past the last window, and the starts counted in it; a start is refused
/// once more than `burst` of them came since the window began.
struct StartLimit {
    /// `StartLimitIntervalSec=`.
    interval: Duration,
    /// `StartLimitBurst=`.
    burst: u32,
    /// Where the window began, and how many starts came in it.
    window: Option<(Duration, u32)>,
}

impl StartLimit {
    /// The limit `tries` writes for a unit of the stop timeout `stop`.
    fn of(tries: Tries, stop: Duration) -> Self {
        Self {
            interval: tries.window(stop),
            burst: tries.count,
            window: None,
        }
    }

    /// Whether a start at `now` is let through.
    fn start(&mut self, now: Duration) -> bool {
        let counted = match self.window {
            Some((begin, counted)) if now.saturating_sub(begin) <= self.interval => {
                (begin, counted.saturating_add(1))
            }
            _ => (now, 1),
        };
        self.window = Some(counted);
        counted.1 <= self.burst
    }
}

/// How a hang goes: each try ended at its timeout, its processes held
/// `held` after -- a share of three stop timeouts `stop` for each try in
/// turn, the kernel's to decide --, and the next start `between` later.
struct Hang<'a> {
    /// The unit's tries.
    tries: Tries,
    /// The unit's stop timeout (`TimeoutStopSec=`).
    stop: Duration,
    /// From a try's end to the next start.
    between: Duration,
    /// Of three stop timeouts, how much each try's processes outlast its
    /// kill, in turn.
    held: &'a [f64],
}

impl Hang<'_> {
    /// How long the `n`th try lasts, from its start to the next.
    fn try_takes(&self, n: usize) -> Duration {
        let share = self.held.iter().copied().cycle().nth(n).unwrap_or(0.0);
        self.tries.each + (self.stop * 3).mul_f64(share) + self.between
    }

    /// When the start that is refused comes, the hang beginning at `at`
    /// after the starts at `before`: the time of the refused start, and how
    /// many of the hang's starts came before it.
    fn refused(&self, before: &[Duration], mut at: Duration) -> (Duration, u32) {
        let mut limit = StartLimit::of(self.tries, self.stop);
        for earlier in before {
            limit.start(*earlier);
        }
        let mut started = 0_u32;
        let mut tried = 0_usize;
        // A start is refused within two windows and a try at most (the
        // property below); the bound on the loop is only that it ends.
        while limit.start(at) {
            at += self.try_takes(tried);
            tried += 1;
            started += 1;
            assert!(started <= 4 * self.tries.count + 4, "no start was refused");
        }
        (at, started)
    }
}

/// Any tries a unit may be given: a millisecond to ten minutes each, one to
/// thirty of them.
fn any_tries() -> impl Strategy<Value = Tries> {
    (1_u64..=600_000, 1_u32..=30).prop_map(|(each, count)| Tries {
        each: Duration::from_millis(each),
        count,
    })
}

/// Any stop timeout a unit may have: a millisecond to systemd's default.
fn any_stop() -> impl Strategy<Value = Duration> {
    let most = u64::try_from(STOP_DEFAULT.as_millis()).expect("ninety seconds in milliseconds");
    (1_u64..=most).prop_map(Duration::from_millis)
}

/// How much each try's processes outlast its kill, of three stop timeouts:
/// not at all, all of them, or anything between.
fn any_held() -> impl Strategy<Value = Vec<f64>> {
    proptest::collection::vec(
        prop_oneof![
            Just(0.0),
            Just(1.0),
            atomos_testkit::floats::within(0.0_f64..=1.0)
        ],
        0..=8,
    )
}

/// Any time between a try's end and the next start, up to
/// [`BETWEEN_TRIES`].
fn any_between() -> impl Strategy<Value = Duration> {
    (0..=BETWEEN_TRIES.as_millis()).prop_map(|millis| {
        Duration::from_millis(u64::try_from(millis).expect("two seconds in milliseconds"))
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: a start that hangs is tried `count` times, then the
    /// unit fails for good -- where the hang opens the start limit's
    /// window, the start after its `count` tries is refused, within the
    /// window, however long the kernel holds each try past its kill up to
    /// three stop timeouts. Technique: property over any tries, stop
    /// timeout, holding and time between two tries up to
    /// [`BETWEEN_TRIES`]. Oracle: systemd's rate limit, as
    /// `ratelimit_below` counts ([`StartLimit`]).
    #[test]
    fn a_hang_that_opens_the_window_is_refused_after_its_tries_within_it(
        tries in any_tries(),
        stop in any_stop(),
        between in any_between(),
        held in any_held(),
    ) {
        let hang = Hang { tries, stop, between, held: &held };
        let (at, started) = hang.refused(&[], Duration::ZERO);
        let window = tries.window(stop);
        prop_assert_eq!(started, tries.count);
        prop_assert!(at <= window, "{at:?} past {window:?}");
    }

    /// Requirement: whatever starts came before -- a person's logout, a
    /// restart by hand -- a hang is given up within two windows and one
    /// try of its first start: the window those starts opened ends, and
    /// the next is the hang's own. Technique: property over any tries,
    /// stop timeout, holding, time between tries, up to `count` earlier
    /// starts anywhere in a window, and the hang from the last of them to
    /// two windows after. Oracle: [`StartLimit`].
    #[test]
    fn a_hang_after_other_starts_is_refused_within_two_windows(
        tries in any_tries(),
        stop in any_stop(),
        between in any_between(),
        held in any_held(),
        earlier in proptest::collection::vec(atomos_testkit::floats::within(0.0_f64..1.0), 0..=30),
        later in atomos_testkit::floats::within(0.0_f64..2.0),
    ) {
        let window = tries.window(stop);
        let mut before: Vec<Duration> = earlier
            .iter()
            .take(usize::try_from(tries.count).expect("thirty tries at most"))
            .map(|share| window.mul_f64(*share))
            .collect();
        before.sort();
        // The hang begins with the last of them or up to two windows after.
        let begins = before.last().copied().unwrap_or_default() + window.mul_f64(later);
        let hang = Hang { tries, stop, between, held: &held };
        let (at, _) = hang.refused(&before, begins);
        let after = at.saturating_sub(begins);
        let bound = window + window + tries.each + stop * 3 + between;
        prop_assert!(after <= bound, "{after:?} after the hang, past {bound:?}");
    }
}

/// Requirement: the window is `count` tries of `each`, three stop
/// timeouts and [`BETWEEN_TRIES`] each, the stop timeout the unit's own
/// ([`Stopped::bound`]). Technique: the desktop's two shapes, a unit
/// stopped as anything, and the boundary of one try. Oracle: the
/// arithmetic, and systemd.service(5)'s default stop timeout.
#[test]
fn the_window_is_every_try_its_stop_waits_and_the_time_after_it() {
    let tries = Tries {
        each: Duration::from_secs(30),
        count: 5,
    };
    assert_eq!(STOP_DEFAULT, Duration::from_secs(90));
    let five = Stopped::Within(Duration::from_secs(5));
    assert_eq!(five.bound(), Duration::from_secs(5));
    for stopped in [Stopped::AsAnything, Stopped::AsAnSshAgent, Stopped::HeldOff] {
        assert_eq!(stopped.bound(), STOP_DEFAULT, "{stopped:?}");
    }
    assert_eq!(tries.window(five.bound()), Duration::from_secs(235));
    assert_eq!(
        tries.window(Stopped::Within(Duration::from_secs(15)).bound()),
        Duration::from_secs(385)
    );
    assert_eq!(
        tries.window(Stopped::AsAnything.bound()),
        Duration::from_secs(1510)
    );
    let once = Tries {
        each: Duration::from_millis(1),
        count: 1,
    };
    assert_eq!(once.window(Duration::ZERO), Duration::from_millis(2001));
}
