// SPDX-License-Identifier: Apache-2.0

//! The empty battery's action (roadmap M22.73) over sequences of readings
//! and sleeps (§7, property tests): the machine is powered off only once
//! every reading for a whole hold awake was of an empty battery on battery,
//! a sleep during the hold begins it again, and it is asked again after
//! its pause while the readings stay empty and called off by one that is
//! not -- the model below says when, from the readings and the clocks
//! alone -- and the cases of a lid closed during the hold and a machine
//! that wakes empty, each by itself.

use std::time::Duration;

use atomos_power::critical::{AGAIN, Critical, HOLD, Moment, Phase, SLEEP, Turn};
use atomos_power::supply::{Battery, EMPTY, Supply};
use proptest::prelude::*;

/// On battery at `percent`.
fn discharging_at(percent: u8) -> Supply {
    Supply {
        mains: false,
        outside: false,
        battery: Some(Battery {
            percent: Some(percent),
            charging: false,
        }),
    }
}

/// A reading: on mains or not, a supply from outside online or not, and
/// the charge.
fn reading() -> impl Strategy<Value = Supply> {
    (any::<bool>(), any::<bool>(), 0_u8..=6).prop_map(|(mains, outside, percent)| Supply {
        mains,
        outside,
        battery: Some(Battery {
            percent: Some(percent),
            charging: mains,
        }),
    })
}

/// How long the machine sleeps before a reading, in milliseconds: mostly
/// not at all, sometimes less than a sleep counts, sometimes hours.
fn sleep() -> impl Strategy<Value = u64> {
    prop_oneof![6 => Just(0_u64), 1 => 1_u64..999, 2 => 1_000_u64..7_200_000]
}

/// The moment `awake` milliseconds awake and `asleep` asleep after the
/// boot.
fn moment(awake: u64, asleep: u64) -> Moment {
    Moment {
        boot: Duration::from_millis(awake + asleep),
        awake: Duration::from_millis(awake),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_machine_is_powered_off_only_after_a_whole_hold_of_empty_readings_awake(
        readings in prop::collection::vec((reading(), 0_u64..30_000, sleep()), 1..40),
    ) {
        let mut critical = Critical::new(HOLD, AGAIN);
        // The model: when, awake, the power-off is to be asked, how long
        // the machine had slept as that was set, and whether it was asked
        // in this hold already.
        let mut held: Option<(Duration, Duration, bool)> = None;
        let (mut awake, mut asleep) = (0_u64, 0_u64);
        for (supply, step, slept) in readings {
            awake += step;
            asleep += slept;
            let now = moment(awake, asleep);
            let empty = !supply.mains
                && supply
                    .battery
                    .and_then(|battery| battery.percent)
                    .is_some_and(|percent| percent <= EMPTY);
            let turn = critical.read(supply, now);
            let wanted = match (empty, held) {
                (true, None) => {
                    held = Some((now.awake + HOLD, now.asleep(), false));
                    Turn::Held
                }
                (true, Some((_, before, _))) if now.asleep() >= before + SLEEP => {
                    held = Some((now.awake + HOLD, now.asleep(), false));
                    Turn::Woke
                }
                (false, Some((_, _, asked))) => {
                    held = None;
                    Turn::CalledOff { asked }
                }
                _ => Turn::None,
            };
            prop_assert_eq!(turn, wanted);
            let due = held.is_some_and(|(at, _, _)| now.awake >= at);
            prop_assert_eq!(critical.due(now), due);
            prop_assert_eq!(critical.powering_off(), held.is_some());
            prop_assert_eq!(
                critical.left(now),
                held.map(|(at, _, _)| at.saturating_sub(now.awake))
            );
            let phase = match held {
                None => Phase::Clear,
                Some((due, asleep, false)) => Phase::Held { due, asleep },
                Some((due, asleep, true)) => Phase::Asked { due, asleep },
            };
            prop_assert_eq!(critical.phase(), phase);
            // Asked where it is due, as the service asks: again after the
            // pause, whatever the answer, while the readings stay empty.
            if due {
                critical.asked(now);
                held = Some((now.awake + AGAIN, now.asleep(), true));
            }
        }
    }
}

#[test]
fn a_lid_closed_during_the_hold_begins_it_again_on_waking() {
    let mut critical = Critical::new(HOLD, AGAIN);
    // Empty five seconds before the lid closed and the machine slept.
    let held = moment(100_000, 0);
    assert_eq!(critical.read(discharging_at(2), held), Turn::Held);
    // Awake again an hour later: the hold's fifteen seconds left are not
    // what is left; the person who opened the lid has the whole hold.
    let woke = moment(105_000, 3_600_000);
    assert_eq!(critical.left(woke), Some(Duration::from_secs(15)));
    assert_eq!(critical.read(discharging_at(1), woke), Turn::Woke);
    assert_eq!(critical.left(woke), Some(HOLD));
    assert!(!critical.due(moment(124_999, 3_600_000)));
    assert!(critical.due(moment(125_000, 3_600_000)));
    critical.asked(moment(125_000, 3_600_000));
    assert_eq!(
        critical.phase(),
        Phase::Asked {
            due: moment(125_000, 3_600_000).awake + AGAIN,
            asleep: woke.asleep()
        }
    );
}

#[test]
fn a_machine_that_wakes_empty_is_held_from_its_first_reading_awake() {
    let mut critical = Critical::new(HOLD, AGAIN);
    // At 8 % as it slept: nothing to do.
    assert_eq!(
        critical.read(discharging_at(8), moment(100_000, 0)),
        Turn::None
    );
    // Emptied in its sleep, which no announcement says: the first reading
    // awake holds it, and the person present sees the warning a whole hold.
    let woke = moment(100_050, 7_200_000);
    assert_eq!(critical.read(discharging_at(1), woke), Turn::Held);
    assert!(!critical.due(woke));
    assert_eq!(critical.left(woke), Some(HOLD));
    // A pause shorter than a sleep is no sleep.
    let paused = moment(110_000, 7_200_999);
    assert_eq!(critical.read(discharging_at(1), paused), Turn::None);
    assert_eq!(critical.left(paused), Some(Duration::from_millis(10_050)));
}
