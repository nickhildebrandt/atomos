// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch over the time since boot (F7) and its laps (F20, F21):
//! for any run of starts, stops and laps, the laps add up to the time
//! counted at the last of them, each keeps its difference to the one
//! before, and the text of a lap is cut to the tenth, never rounded. A
//! stopwatch kept and restored in its boot is the stopwatch it was; across
//! a restart it counts on by the wall clock, never below what it counted
//! (decision 0138, section 4). Of three laps or more that differ, the
//! fastest and the slowest are named, the earliest of equals.

mod common;

use std::cmp::Ordering;

use atomos_clocks_model::Timestamp;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::stopwatch::{EXTREMES_FROM, Kept, State, Stopwatch, extremes};
use atomos_time_notation::duration::{Face, Precision, running};
use proptest::prelude::*;

use common::moments::boot;

#[test]
fn a_lap_of_0_3_seconds_is_written_as_3_tenths() {
    // F21: upstream wrote (int)(0.3 * 10) as 2.
    let mut stopwatch = Stopwatch::new();
    stopwatch.start(boot(0));
    let lap = stopwatch.lap(boot(300));
    assert_eq!(
        lap.map(|lap| running(lap.duration, Precision::Tenths, '.'))
            .as_deref(),
        Some("0\u{2236}00.3")
    );
    assert_eq!(Face::of(boot(59_990)).tenths, 9);
}

/// A boot's identity.
const BOOT: &str = "0d7f3c6e-55aa-4f0e-9b1c-2a3b4c5d6e7f";

/// The identity of the boot after.
const NEXT_BOOT: &str = "1e8a4d7f-66bb-4a1f-8c2d-3b4c5d6e7f80";

/// A moment of `boot`, `since_boot` milliseconds into it, the wall clock
/// at `wall` seconds of the epoch.
fn reading_at(boot_id: &str, since_boot: u64, wall: i64) -> Moment {
    Moment {
        boot: boot_id.to_owned(),
        since_boot: boot(since_boot),
        wall: Timestamp::from_second(wall).unwrap_or(Timestamp::UNIX_EPOCH),
    }
}

/// A stopwatch after a run of starts, stops and laps; the moment since
/// boot of the last.
fn run(steps: &[(u64, u8)]) -> (Stopwatch, u64) {
    let mut stopwatch = Stopwatch::new();
    let mut now = 0;
    for &(forward, act) in steps {
        now += forward;
        match act {
            0 => stopwatch.start(boot(now)),
            1 => stopwatch.stop(boot(now)),
            2 => {
                let _ = stopwatch.lap(boot(now));
            }
            _ => stopwatch.reset(),
        }
    }
    (stopwatch, now)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_fastest_and_the_slowest_are_the_least_and_the_most_and_the_earliest_of_equals(
        laps in proptest::collection::vec(0_u64..6, 0..12),
    ) {
        let laps: Vec<std::time::Duration> =
            laps.into_iter().map(std::time::Duration::from_secs).collect();
        match extremes(&laps) {
            None => prop_assert!(
                laps.len() < EXTREMES_FROM || laps.iter().all(|lap| *lap == laps[0])
            ),
            Some((fastest, slowest)) => {
                prop_assert!(laps.len() >= EXTREMES_FROM);
                prop_assert!(laps[fastest] < laps[slowest]);
                prop_assert!(laps.iter().all(|lap| laps[fastest] <= *lap && *lap <= laps[slowest]));
                prop_assert!(laps[..fastest].iter().all(|lap| *lap > laps[fastest]));
                prop_assert!(laps[..slowest].iter().all(|lap| *lap < laps[slowest]));
            }
        }
    }

    #[test]
    fn a_stopwatch_kept_and_restored_within_its_boot_is_unchanged(
        steps in proptest::collection::vec((0_u64..100_000, 0_u8..5), 0..40),
        later in 0_u64..1_000_000,
    ) {
        let (stopwatch, at) = run(&steps);
        let kept_at = reading_at(BOOT, at, 1_800_000_000);
        let kept = stopwatch.kept(&kept_at);
        prop_assert_eq!(&Stopwatch::restored(&kept, &kept_at), &stopwatch);
        let now = reading_at(BOOT, at + later, 1_800_000_000 + 7);
        let restored = Stopwatch::restored(&kept, &now);
        prop_assert_eq!(restored.elapsed(now.since_boot), stopwatch.elapsed(now.since_boot));
        prop_assert_eq!(restored.laps(), stopwatch.laps());
    }

    #[test]
    fn a_running_stopwatch_counts_on_by_the_wall_clock_after_a_restart(
        steps in proptest::collection::vec((0_u64..100_000, 0_u8..3), 1..40),
        gap in 0_i64..1_000_000,
        since_boot in 0_u64..10_000_000,
    ) {
        let (mut stopwatch, at) = run(&steps);
        stopwatch.start(boot(at));
        let kept = stopwatch.kept(&reading_at(BOOT, at, 1_800_000_000));
        let now = reading_at(NEXT_BOOT, since_boot, 1_800_000_000 + gap);
        let restored = Stopwatch::restored(&kept, &now);
        prop_assert_eq!(restored.state(), State::Running);
        let gap = std::time::Duration::from_secs(gap.unsigned_abs());
        prop_assert_eq!(restored.elapsed(now.since_boot), stopwatch.elapsed(boot(at)) + gap);
    }

    #[test]
    fn a_restored_stopwatch_never_counts_below_what_it_counted(
        state in 0_usize..3,
        counted in 0_u64..u64::from(u32::MAX),
        started in proptest::option::of((0_u64..10_000_000, -1_000_000_i64..1_000_000)),
        same_boot: bool,
        since_boot in 0_u64..10_000_000,
    ) {
        let kept = Kept {
            state: State::ALL[state],
            counted: boot(counted),
            started: started.map(|(since_boot, wall)| reading_at(BOOT, since_boot, 1_800_000_000 + wall)),
            laps: Vec::new(),
        };
        let now = reading_at(if same_boot { BOOT } else { NEXT_BOOT }, since_boot, 1_800_000_000);
        let restored = Stopwatch::restored(&kept, &now);
        prop_assert!(restored.elapsed(now.since_boot) >= kept.counted);
        prop_assert!(restored.state() != State::Running || kept.started.is_some());
    }

    #[test]
    fn laps_add_up_to_the_time_at_the_last(
        steps in proptest::collection::vec((0_u64..100_000, 0_u8..4), 1..60),
    ) {
        let mut stopwatch = Stopwatch::new();
        let mut now = 0;
        let mut last_lap = None;
        for (forward, act) in steps {
            now += forward;
            match act {
                0 => stopwatch.start(boot(now)),
                1 => stopwatch.stop(boot(now)),
                _ => {
                    if stopwatch.lap(boot(now)).is_some() {
                        last_lap = Some(stopwatch.elapsed(boot(now)));
                    }
                }
            }
        }
        let laps = stopwatch.laps();
        let total = laps.iter().map(|lap| lap.duration).sum();
        prop_assert_eq!(last_lap.unwrap_or_default(), total);
        for (index, pair) in laps.windows(2).enumerate() {
            let (ordering, by) = pair[1].delta.unwrap_or((Ordering::Equal, boot(0)));
            prop_assert_eq!(ordering, pair[1].duration.cmp(&pair[0].duration));
            prop_assert_eq!(by, pair[1].duration.abs_diff(pair[0].duration));
            prop_assert_eq!(pair[1].index, u32::try_from(index + 2).unwrap_or_default());
        }
        prop_assert!(laps.first().is_none_or(|lap| lap.delta.is_none()));
        if stopwatch.state() != State::Running {
            prop_assert_eq!(stopwatch.elapsed(boot(now)), stopwatch.elapsed(boot(now + 1_000)));
        }
    }

    #[test]
    fn a_lap_s_text_is_cut_to_the_tenth(milliseconds: u64) {
        let text = running(boot(milliseconds), Precision::Tenths, '.');
        let tenth = (milliseconds % 1_000) / 100;
        let ending = format!(".{tenth}");
        prop_assert!(text.ends_with(&ending));
    }
}
