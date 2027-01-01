// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `cpu.stat`, the processor time the kernel accounts to it: a
//! flat-keyed file, a line a key -- `<key> <value>`, one space between --
//! of which every group has `usage_usec`, `user_usec` and `system_usec`,
//! whatever its controllers, and a group with the processor controller
//! more (`nr_periods`, `core_sched.force_idle_usec` and others, the set
//! growing from one kernel to the next). The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "cpu.stat".

use crate::process::ProcessorTime;

atomos_error::error! {
    /// Why a text is no `cpu.stat` this reader can take: the kernel never
    /// writes it so, and a test or a fuzzer may.
    #[error("{0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(String);
}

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

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition of
    //! its texts and by property.

    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, read};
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
