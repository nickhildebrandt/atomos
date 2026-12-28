// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `cpu.stat`, the processor time the kernel accounts to it: a
//! flat-keyed file, a line a key -- `<key> <value>`, one space between --
//! of which every group has `usage_usec`, `user_usec` and `system_usec`,
//! whatever its controllers, and a group with the processor controller
//! more (`nr_periods`, `core_sched.force_idle_usec` and others, the set
//! growing from one kernel to the next). The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "cpu.stat". Read here for the
//! processor time ([`read`]) and for how often the group's bound held it
//! back ([`throttling`]).

use crate::process::ProcessorTime;

/// Why a text is no `cpu.stat` this reader can take: the kernel never
/// writes it so, and a test or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(String);

/// The processor time `text` says: its `user_usec` and `system_usec`, the
/// microseconds the group's processes spent in user mode and in the kernel
/// on their behalf -- split by the kernel from the scheduler's count, so
/// that the two add up to its `usage_usec` but for a microsecond rounded
/// away in each. A key it does not ask for is passed over, whatever it
/// holds; each it asks for must be there once, as a count.
///
/// # Errors
///
/// An [`Error`] naming the key that is missing, given twice, or no count
/// of microseconds.
pub fn read(text: &str) -> Result<ProcessorTime, Error> {
    let (mut user, mut system) = (None, None);
    for line in text.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        let slot = match key {
            "user_usec" => &mut user,
            "system_usec" => &mut system,
            _ => continue,
        };
        if slot.is_some() {
            return Err(Error(format!("`{key}` is given twice")));
        }
        let microseconds: u64 = value.parse().map_err(|_| {
            Error(format!(
                "`{key}` is `{}`, which is no count of microseconds",
                value.escape_debug()
            ))
        })?;
        *slot = Some(std::time::Duration::from_micros(microseconds));
    }
    let given = |slot: Option<std::time::Duration>, key: &str| {
        slot.ok_or_else(|| Error(format!("`{key}` is not given")))
    };
    Ok(ProcessorTime {
        user: given(user, "user_usec")?,
        system: given(system, "system_usec")?,
    })
}

/// How often a group's bound of the processor (`cpu.max`) held it back,
/// counted since the group was made: of the periods in which it ran, those
/// in which it used its quota up and waited for the next, and how long its
/// processes waited so in all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttling {
    /// The periods in which a process of the group was runnable
    /// (`nr_periods`).
    pub periods: u64,
    /// Those of them in which the group used its quota up and was held
    /// back to the period's end (`nr_throttled`).
    pub throttled: u64,
    /// How long it was held back in all (`throttled_usec`).
    pub held_back: std::time::Duration,
}

/// The throttling `text` says ([`Throttling`]): its `nr_periods`,
/// `nr_throttled` and `throttled_usec`, which the kernel writes together
/// for a group the processor controller was handed down to, and none of
/// which it writes for another -- said as none. A key it does not ask for
/// is passed over, whatever it holds.
///
/// # Errors
///
/// An [`Error`] naming the key that is given twice or as no count, or
/// that is missing beside another of the three.
pub fn throttling(text: &str) -> Result<Option<Throttling>, Error> {
    let mut counts = [None; 3];
    for line in text.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        let at = match key {
            "nr_periods" => 0,
            "nr_throttled" => 1,
            "throttled_usec" => 2,
            _ => continue,
        };
        if counts[at].is_some() {
            return Err(Error(format!("`{key}` is given twice")));
        }
        counts[at] = Some(super::digits(value).ok_or_else(|| {
            Error(format!(
                "`{key}` is `{}`, which is no count",
                value.escape_debug()
            ))
        })?);
    }
    match counts {
        [None, None, None] => Ok(None),
        [Some(periods), Some(throttled), Some(held_back)] => Ok(Some(Throttling {
            periods,
            throttled,
            held_back: std::time::Duration::from_micros(held_back),
        })),
        _ => {
            let missing = ["nr_periods", "nr_throttled", "throttled_usec"]
                .into_iter()
                .zip(counts)
                .find_map(|(key, count)| count.is_none().then_some(key))
                .unwrap_or("nr_periods");
            Err(Error(format!(
                "`{missing}` is not given beside the processor controller's other counts"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition of
    //! its texts and by property.

    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, Throttling, read, throttling};
    use crate::process::ProcessorTime;

    /// A `cpu.stat` as Linux 6.12 writes it for a group with the processor
    /// controller: the three keys every group has, then the controller's.
    const WRITTEN: &str = "usage_usec 3712589\nuser_usec 2501003\nsystem_usec 1211586\n\
        core_sched.force_idle_usec 0\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\n\
        nr_bursts 0\nburst_usec 0\n";

    /// Verifies: REQ-SYSCALL-5. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst, "cpu.stat").
    #[test]
    fn a_well_formed_cpu_stat_says_its_user_and_system_microseconds() {
        let read_as = |text: &str| {
            read(text).map(|time| {
                (
                    time.user.as_micros(),
                    time.system.as_micros(),
                    time.total().as_micros(),
                )
            })
        };
        assert_eq!(read_as(WRITTEN), Ok((2_501_003, 1_211_586, 3_712_589)));
        let core = "usage_usec 3712589\nuser_usec 2501003\nsystem_usec 1211586\n";
        assert_eq!(read_as(core), Ok((2_501_003, 1_211_586, 3_712_589)));
    }

    /// Verifies: REQ-SYSCALL-5. Technique: partition. Oracle: specification
    /// (the flat-keyed format: keys added from one kernel to the next).
    #[test]
    fn keys_it_does_not_ask_for_are_passed_over_whatever_they_hold() {
        let extra = "user_usec 1\nnewer_key a\nsystem_usec 2\nno-space\n\n";
        assert_eq!(
            read(extra).map(|time| (time.user.as_micros(), time.system.as_micros())),
            Ok((1, 2))
        );
    }

    /// Verifies: REQ-SYSCALL-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_missing_twice_given_or_uncountable_key_is_refused_by_name() {
        let refused = |text: &str| read(text).map_err(|Error(why)| why);
        assert_eq!(
            refused("usage_usec 3\nuser_usec 1\n"),
            Err("`system_usec` is not given".to_owned())
        );
        assert_eq!(
            refused("system_usec 1\n"),
            Err("`user_usec` is not given".to_owned())
        );
        assert_eq!(
            refused("user_usec 1\nuser_usec 2\nsystem_usec 1\n"),
            Err("`user_usec` is given twice".to_owned())
        );
        assert_eq!(
            refused("user_usec -1\nsystem_usec 1\n"),
            Err("`user_usec` is `-1`, which is no count of microseconds".to_owned())
        );
        assert_eq!(
            refused("user_usec\nsystem_usec 1\n"),
            Err("`user_usec` is ``, which is no count of microseconds".to_owned())
        );
        assert_eq!(
            refused("user_usec 1\tx\nsystem_usec 1\n"),
            Err("`user_usec` is `1\\tx`, which is no count of microseconds".to_owned())
        );
    }

    /// Verifies: REQ-SYSCALL-5. Technique: boundary. Oracle: specification
    /// (a count of the kernel's is an unsigned 64-bit integer).
    #[test]
    fn a_count_past_sixty_four_bits_is_refused_and_the_largest_taken() {
        let largest = format!("user_usec {}\nsystem_usec 0\n", u64::MAX);
        assert_eq!(
            read(&largest).map(|time| time.user.as_micros()),
            Ok(u128::from(u64::MAX))
        );
        let past = "user_usec 18446744073709551616\nsystem_usec 0\n";
        assert_eq!(
            read(past),
            Err(Error(
                "`user_usec` is `18446744073709551616`, which is no count of microseconds"
                    .to_owned()
            ))
        );
    }

    /// Verifies: REQ-SYSCALL-5. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst, "cpu.stat": the three counts written together for a
    /// group with the processor controller, none for one without).
    #[test]
    fn a_group_s_throttling_is_its_three_counts_or_none_without_the_controller() {
        let throttled = "usage_usec 9\nuser_usec 5\nsystem_usec 4\nnr_periods 1200\n\
            nr_throttled 310\nthrottled_usec 2750000\nnr_bursts 0\nburst_usec 0\n";
        let read = throttling(throttled).expect("read").expect("throttled");
        assert_eq!(
            (read.periods, read.throttled, read.held_back.as_micros()),
            (1200, 310, 2_750_000)
        );
        assert_eq!(
            throttling(WRITTEN),
            Ok(Some(Throttling {
                periods: 0,
                throttled: 0,
                held_back: Duration::ZERO,
            }))
        );
        // A group without the controller: the three every group has alone.
        let core = "usage_usec 3712589\nuser_usec 2501003\nsystem_usec 1211586\n";
        assert_eq!(throttling(core), Ok(None));
    }

    /// Verifies: REQ-SYSCALL-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_throttling_count_missing_twice_given_or_uncountable_is_refused_by_name() {
        let refused = |text: &str| throttling(text).map_err(|Error(why)| why);
        assert_eq!(
            refused("nr_periods 1\nthrottled_usec 2\n"),
            Err(
                "`nr_throttled` is not given beside the processor controller's other counts"
                    .to_owned()
            )
        );
        assert_eq!(
            refused("nr_throttled 1\nthrottled_usec 2\n"),
            Err(
                "`nr_periods` is not given beside the processor controller's other counts"
                    .to_owned()
            )
        );
        assert_eq!(
            refused("nr_periods 1\nnr_throttled 2\n"),
            Err(
                "`throttled_usec` is not given beside the processor controller's other counts"
                    .to_owned()
            )
        );
        assert_eq!(
            refused("nr_periods +1\nnr_throttled 2\nthrottled_usec 3\n"),
            Err("`nr_periods` is `+1`, which is no count".to_owned())
        );
        assert_eq!(
            refused("nr_periods 1\nnr_periods 1\n"),
            Err("`nr_periods` is given twice".to_owned())
        );
        assert_eq!(
            refused("nr_throttled -1\n"),
            Err("`nr_throttled` is `-1`, which is no count".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-5. Technique: property. Oracle:
        /// specification (whatever keys stand around the three and in
        /// whatever order, the three read are the three written).
        #[test]
        fn any_throttling_the_kernel_could_write_is_read_as_written(
            periods in any::<u64>(),
            throttled in any::<u64>(),
            held_back in any::<u64>(),
            others in proptest::collection::vec(("[a-z_.]{1,24}", any::<u64>()), 0..8),
        ) {
            let mut lines: Vec<String> = others
                .into_iter()
                .filter(|(key, _)| !["nr_periods", "nr_throttled", "throttled_usec"].contains(&key.as_str()))
                .map(|(key, value)| format!("{key} {value}"))
                .collect();
            lines.push(format!("throttled_usec {held_back}"));
            lines.insert(lines.len() / 2, format!("nr_periods {periods}"));
            lines.insert(0, format!("nr_throttled {throttled}"));
            let text = lines.join("\n") + "\n";
            prop_assert_eq!(
                throttling(&text),
                Ok(Some(Throttling {
                    periods,
                    throttled,
                    held_back: Duration::from_micros(held_back),
                }))
            );
        }

        /// Verifies: REQ-SYSCALL-5. Technique: property. Oracle:
        /// specification (whatever keys stand around the two and in
        /// whatever order, the two read are the two written).
        #[test]
        fn any_cpu_stat_the_kernel_could_write_says_its_two_counts(
            user in any::<u64>(),
            system in any::<u64>(),
            others in proptest::collection::vec(("[a-z_.]{1,24}", any::<u64>()), 0..8),
            at in any::<proptest::sample::Index>(),
        ) {
            let mut lines: Vec<String> = others
                .into_iter()
                .filter(|(key, _)| key != "user_usec" && key != "system_usec")
                .map(|(key, value)| format!("{key} {value}"))
                .collect();
            lines.insert(at.index(lines.len() + 1), format!("user_usec {user}"));
            lines.insert(at.index(lines.len() + 1), format!("system_usec {system}"));
            let text = lines.join("\n") + "\n";
            prop_assert_eq!(
                read(&text),
                Ok(ProcessorTime {
                    user: Duration::from_micros(user),
                    system: Duration::from_micros(system),
                })
            );
        }
    }
}
