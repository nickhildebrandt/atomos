// SPDX-License-Identifier: Apache-2.0

//! A resume of the test laptop split by the harness as it splits each of
//! `suspend`'s and `lid`'s (decision 0263): the lid's cycle of 2026-12-23
//! 11:48 (measurement 0336), recorded by a tracefs instance on the boot
//! clock as the harness's recorder makes one. The recording as made is
//! `fixtures/resume/lid-capture.txt`; `make-fixtures.py` beside it takes
//! out the events the recorder does not enable -- interrupts, the RTC's,
//! wakeup sources -- makes the header's account the count of what is left
//! and puts its two marks of the wall clock, written by the measurement's
//! script, in the recorder's words; every other line is the kernel's.
//!
//! The harness's own record of that cycle said a resume of 731,739 us
//! after the alarm, set for the RTC's second 1798022883; the measurement
//! split it by hand into noirq 305 ms, early 6 with 17 before it, devices 390
//! (e1000e alone 388), thaw 2 to 6, and the first blank 286 ms after the
//! thaw.

use atomos_hardware_harness::resume::{self, Phase, trace};

/// The recording.
const LID: &str = include_str!("fixtures/resume/lid.trace");

/// The alarm, on the wall clock: the RTC's second.
const ALARM: i64 = 1_798_022_883_000_000_000;

/// The harness running again, on the wall clock.
const BACK: i64 = ALARM + 731_739_000;

#[test]
fn the_test_laptop_s_lid_resume_is_split_into_the_phases_measurement_0336_found_by_hand() {
    let trace = trace::read(LID).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((trace.kept, trace.lost()), (6_241, 0));
    let split = resume::split(&trace, ALARM, BACK, true)
        .unwrap_or_else(|unsplit| panic!("{}", atomos_error::said(&unsplit)));
    assert_eq!(
        split.phases,
        [
            -250_518,
            5_813_000,
            305_262_000,
            24_458_000,
            390_417_000,
            1_539_000,
            2_616_000,
            1_884_518
        ]
    );
    assert_eq!(split.phases.iter().sum::<i64>(), BACK - ALARM);
    assert_eq!(split.wakes, 1);
    assert_eq!(split.failed, []);
    assert_eq!(split.first_blank, Some(286_074_000));
    // The two marks agree to 24 us: no step of the wall clock.
    assert_eq!(split.drift, -23_718);
    assert_eq!(
        split
            .slowest
            .iter()
            .map(|callback| (
                callback.device.as_str(),
                callback.phase,
                callback.nanoseconds
            ))
            .collect::<Vec<_>>(),
        [
            ("e1000e 0000:00:1f.6", Phase::Devices, 389_256_000),
            ("pcieport 0000:00:06.0", Phase::Noirq, 304_858_000),
            ("i915 0000:00:02.0", Phase::Devices, 266_807_000)
        ]
    );
    assert_eq!(
        split.to_string(),
        "wake -0.2 ms, platform-resume 5.8 ms, noirq 305.2 ms, early 24.4 ms, devices 390.4 ms, \
         complete 1.5 ms, thaw 2.6 ms, program 1.8 ms; the platform woke once; the slowest \
         devices: e1000e 0000:00:1f.6 in devices 389.2 ms, pcieport 0000:00:06.0 in noirq \
         304.8 ms, i915 0000:00:02.0 in devices 266.8 ms; the first blank 286.0 ms after the thaw"
    );
}
