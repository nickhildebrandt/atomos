// SPDX-License-Identifier: Apache-2.0

//! What a virtual machine's host took from it over a span: the time the
//! machine did not run, read inside it from its kernel's own accounting
//! (measurement 0520; roadmap M0.649). Two figures, each as the kernel
//! counts it:
//!
//! | Figure | Read from | What it shows, and what not |
//! | --- | --- | --- |
//! | Steal | `/proc/stat`'s first line, its eighth count, every processor's together ([`crate::free::processors_accounted`]) | The time the host's scheduler kept a runnable processor of the machine waiting: a host whose processors were busy with other work. Not a machine the host did not run at all -- a QEMU stopped, a host that itself stood still -- which keeps no processor waiting: a QEMU stopped 25 seconds left at most 1.2 s of it |
//! | Unaccounted | the clock against each processor's whole account of `/proc/stat` (`cpu<N>`: every state, steal among it), the least of the processors | The time every processor of the machine was accounted to nothing while the clock went on: a busy processor is accounted a tick for each timer interrupt it takes, and a stopped one takes none. A processor idle when its host stopped it is accounted idle for the time, so the machine's figure is the least of its processors': only where every one of them lacked the time. Steal is accounted, so the two never count the same time |
//!
//! The clock is the caller's: the monotonic one, which a machine's own
//! suspend does not advance. What the unaccounted time cannot tell is a
//! host's standstill from a processor of the machine's own held from its
//! timer with its interrupts off, which the kernel says as a soft lockup
//! as it says a host's -- so it is said, never taken off anything: what a
//! claim is judged by is the claim's (decision 0152).
//!
//! The ticks are hundredths of a second ([`crate::free::TICK`]) and a busy
//! processor's current tick is not yet counted: each figure is good to a
//! few hundredths.

use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::processor_ticks::Accounted;

use crate::free::{TICK, processors_accounted};
use crate::inventory::Unread;

/// The machine's clock and its kernel's accounting of its processors at
/// one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The clock, as the caller read it.
    pub clock: Duration,
    /// What `/proc/stat` accounted then.
    pub accounted: Accounted,
}

/// What the machine's host took from it between two readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// The steal time of every processor together.
    pub steal: Duration,
    /// The time every processor was accounted to nothing, steal not among
    /// it.
    pub unaccounted: Duration,
}

/// The reading of the machine under `root`, its clock `clock`.
///
/// # Errors
///
/// [`Unread`] where `/proc/stat` cannot be read or does not account the
/// processors as the kernel writes it.
pub fn reading(root: &Path, clock: Duration) -> Result<Reading, Unread> {
    Ok(Reading {
        clock,
        accounted: processors_accounted(root)?,
    })
}

/// How many ticks a processor's whole account may read less a moment
/// later: the kernel rounds its idle time and its time waiting for I/O down
/// to ticks each, and moves an idle stretch from the one to the other as
/// the tasks waiting for I/O come and go (`proc_stat(5)`: the waiting time
/// may decrease), so their sum may lose the one tick the two roundings
/// part.
const ROUNDED: u64 = 1;

/// What the host took between `before` and `after`, two readings of one
/// machine in that order: the steal they differ by, and the least, over
/// every processor both name, of the clock's advance less the processor's
/// account's -- nought where its account kept up, or fell by its rounding,
/// one tick at most. None where they are no two readings of one machine in
/// that order: the clock went back, the steal or a processor's account fell
/// further, or they name no processor in common.
#[must_use]
pub fn taken(before: &Reading, after: &Reading) -> Option<Taken> {
    let span = after.clock.checked_sub(before.clock)?;
    let ticked = |ticks: u64| TICK.checked_mul(u32::try_from(ticks).ok()?);
    let steal = ticked(after.accounted.steal.checked_sub(before.accounted.steal)?)?;
    let mut least: Option<Duration> = None;
    for (number, now) in &after.accounted.each {
        let Some((_, then)) = before
            .accounted
            .each
            .iter()
            .find(|(known, _)| known == number)
        else {
            continue;
        };
        let grown = now
            .checked_sub(*then)
            .or_else(|| (then.saturating_sub(*now) <= ROUNDED).then_some(0))?;
        let lacking = span.saturating_sub(ticked(grown)?);
        least = Some(least.map_or(lacking, |least| least.min(lacking)));
    }
    Some(Taken {
        steal,
        unaccounted: least?,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::processor_ticks::Accounted;
    use proptest::prelude::*;

    use super::{Reading, Taken, reading, taken};
    use crate::free::TICK;
    use crate::inventory::Unread;

    /// A reading at `seconds` on the clock, the steal `steal` ticks and the
    /// processors `each`.
    fn at(seconds: u64, steal: u64, each: &[(usize, u64)]) -> Reading {
        Reading {
            clock: Duration::from_secs(seconds),
            accounted: Accounted {
                steal,
                each: each.to_vec(),
            },
        }
    }

    /// What `taken` says, in milliseconds: the steal, and the time
    /// accounted to nothing.
    fn milliseconds(taken: Taken) -> (u128, u128) {
        (taken.steal.as_millis(), taken.unaccounted.as_millis())
    }

    /// Requirement: REQ-TEST-894 -- a machine its host stopped is read as
    /// the time no processor was accounted, and one whose host's processors
    /// were busy as steal. Technique: scenario, the two kinds of measurement
    /// 0520 planted in the readings: a QEMU stopped 25 s of a 40-second span
    /// with no steal, and one throttled to half its processor's time, whose
    /// steal the kernel accounts. Oracle: the measurement's own figures.
    #[test]
    fn a_stopped_machine_is_read_as_unaccounted_and_a_throttled_one_as_steal() {
        // One processor, 40 s on the clock, 15 of them accounted: stopped 25.
        let stopped = taken(&at(100, 7, &[(0, 1000)]), &at(140, 7, &[(0, 2500)]));
        assert_eq!(stopped.map(milliseconds), Some((0, 25_000)));
        // Two processors, 40 s, each accounted all of it, half of it steal.
        let throttled = taken(
            &at(100, 0, &[(0, 0), (1, 0)]),
            &at(140, 4000, &[(0, 4000), (1, 4000)]),
        );
        assert_eq!(throttled.map(milliseconds), Some((40_000, 0)));
    }

    /// Requirement: REQ-TEST-894. Technique: partition -- an idle processor
    /// beside a stopped one, a processor that came or went between the two,
    /// and an account ahead of the clock by a tick. Oracle: the module's
    /// table: the least of the processors, nought where an account kept up.
    #[test]
    fn the_machine_stood_still_only_as_long_as_its_least_lacking_processor() {
        // The idle one was accounted the whole span: nothing is taken.
        assert_eq!(
            taken(
                &at(0, 0, &[(0, 0), (1, 0)]),
                &at(10, 0, &[(0, 0), (1, 1000)])
            )
            .map(|taken| taken.unaccounted),
            Some(Duration::ZERO)
        );
        // Each lacked some: the least.
        assert_eq!(
            taken(
                &at(0, 0, &[(0, 0), (1, 0)]),
                &at(10, 0, &[(0, 200), (1, 700)])
            )
            .map(milliseconds),
            Some((0, 3000))
        );
        // A processor only one reading names is passed over.
        assert_eq!(
            taken(
                &at(0, 0, &[(0, 0), (2, 0)]),
                &at(10, 0, &[(0, 400), (3, 0)])
            )
            .map(milliseconds),
            Some((0, 6000))
        );
        // Accounted a tick ahead of the clock: nought, not less.
        assert_eq!(
            taken(&at(0, 0, &[(0, 0)]), &at(10, 0, &[(0, 1001)])).map(|taken| taken.unaccounted),
            Some(Duration::ZERO)
        );
    }

    /// Requirement: REQ-TEST-894. Technique: partition of what are no two
    /// readings of one machine in their order. Oracle: none for each.
    #[test]
    fn two_readings_out_of_order_or_of_no_processor_in_common_say_nothing() {
        let now = at(10, 5, &[(0, 100)]);
        // The clock went back; the steal fell; a processor's account fell
        // by more than its rounding.
        assert_eq!(taken(&now, &at(9, 5, &[(0, 100)])), None);
        assert_eq!(taken(&now, &at(11, 4, &[(0, 100)])), None);
        assert_eq!(taken(&now, &at(11, 5, &[(0, 98)])), None);
        // By its rounding: accounted nothing meanwhile.
        assert_eq!(
            taken(&now, &at(11, 5, &[(0, 99)])).map(milliseconds),
            Some((0, 1000))
        );
        // No processor in common.
        assert_eq!(taken(&now, &at(11, 5, &[(1, 100)])), None);
        // The same moment: nothing taken.
        assert_eq!(
            taken(&now, &now),
            Some(Taken {
                steal: Duration::ZERO,
                unaccounted: Duration::ZERO,
            })
        );
        // More ticks than a span holds.
        assert_eq!(taken(&now, &at(11, u64::MAX, &[(0, 100)])), None);
        assert_eq!(taken(&now, &at(11, 5, &[(0, u64::MAX)])), None);
    }

    /// Requirement: REQ-TEST-894. Technique: partition of the machine's
    /// file. Oracle: `proc_stat(5)`, as a kernel of 6.12 writes it.
    #[test]
    fn a_reading_is_the_clock_given_and_the_machine_s_file() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            reading(root.path(), Duration::ZERO),
            Err(Unread::File { .. })
        ));
        std::fs::create_dir_all(root.path().join("proc")).expect("made");
        std::fs::write(root.path().join("proc/stat"), "cpu  1 2 3 4 5 6 7 8\n").expect("written");
        assert!(matches!(
            reading(root.path(), Duration::ZERO),
            Err(Unread::Malformed { .. })
        ));
        std::fs::write(
            root.path().join("proc/stat"),
            "cpu  1 2 3 4 5 6 7 8 0 0\ncpu0 1 2 3 4 5 6 7 8 0 0\n",
        )
        .expect("written");
        assert_eq!(
            reading(root.path(), TICK * 300).ok(),
            Some(at(3, 8, &[(0, 36)]))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: REQ-TEST-894. Technique: property over any two
        /// readings of one processor in order. Oracle: the figures add up
        /// -- what the host took never exceeds the span, and the
        /// processor's account and its lack are the span.
        #[test]
        fn what_was_taken_never_exceeds_the_span(
            span in 0_u64..100_000,
            accounted in 0_u64..10_000_000,
            steal in 0_u64..10_000,
        ) {
            let before = Reading {
                clock: Duration::ZERO,
                accounted: Accounted { steal: 0, each: vec![(0, 0)] },
            };
            let after = Reading {
                clock: Duration::from_millis(span),
                accounted: Accounted { steal, each: vec![(0, accounted)] },
            };
            let taken = taken(&before, &after).expect("two readings in order");
            prop_assert!(taken.unaccounted <= Duration::from_millis(span));
            prop_assert_eq!(
                taken.unaccounted,
                Duration::from_millis(span).saturating_sub(Duration::from_millis(accounted * 10))
            );
            prop_assert_eq!(taken.steal, Duration::from_millis(steal * 10));
        }
    }
}
