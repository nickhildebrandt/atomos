// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `memory.events`: how often the kernel met each of the group's
//! memory boundaries, for the group and those beneath it (a flat-keyed
//! file, a line `<key> <count>` each). `low`, `high` and `max` count the
//! times it reclaimed below the protection, throttled above `memory.high`
//! and was about to pass `memory.max`; `oom` the times the group's usage
//! was about to pass its bound and allocations failed; `oom_kill` the
//! processes the out-of-memory killer ended in it, of any reason;
//! `oom_group_kill` the times it ended the group whole. The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "memory.events" -- counted
//! up the hierarchy, so a parent's counts hold its children's (the
//! `memory_localevents` mount option aside, which no atomos machine sets).

/// What a group's `memory.events` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryEvents {
    /// Reclaimed below its protection, `memory.low`, under pressure.
    pub low: u64,
    /// Throttled and reclaimed above `memory.high`.
    pub high: u64,
    /// About to pass `memory.max`, so reclaimed directly.
    pub max: u64,
    /// Its bound reached and an allocation about to fail.
    pub oom: u64,
    /// Processes the out-of-memory killer ended in it.
    pub oom_kill: u64,
    /// Times the killer ended it whole (`memory.oom.group`).
    pub oom_group_kill: u64,
}

atomos_error::error! {
    /// Why a text is no `memory.events` this reader can take: one of the keys
    /// the kernel always writes is missing, said twice or no count. The kernel
    /// never writes it so, and a test or a fuzzer may.
    #[error("it says no `{0}` as one count, once")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(&'static str);
}

/// What `text` counts. A key the reader does not know -- one a later
/// kernel adds -- is passed over.
///
/// # Errors
///
/// An [`Error`] naming the first of the six counts it does not say once as
/// one count.
pub fn read(text: &str) -> Result<MemoryEvents, Error> {
    let count = |key: &'static str| {
        let mut said = text
            .lines()
            .filter_map(|line| line.strip_prefix(key)?.strip_prefix(' '));
        match (said.next(), said.next()) {
            (Some(count), None) => count.parse::<u64>().map_err(|_| Error(key)),
            _ => Err(Error(key)),
        }
    };
    Ok(MemoryEvents {
        low: count("low")?,
        high: count("high")?,
        max: count("max")?,
        oom: count("oom")?,
        oom_kill: count("oom_kill")?,
        oom_group_kill: count("oom_group_kill")?,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition, by
    //! a group's file as a build machine wrote it, and by property.

    use proptest::prelude::*;

    use super::{Error, MemoryEvents, read};

    /// `user.slice` of atomos-build15 at the end of guestsfit's effect run
    /// beside its 90 % bound (2026-12-27, M5), as its recorder kept it.
    const BOUND: &str = "low 0\nhigh 0\nmax 4679672\noom 4\noom_kill 1\noom_group_kill 0\n";

    /// Verifies: REQ-SYSCALL-7. Technique: partition, boundary. Oracle:
    /// specification (cgroup-v2.rst, "memory.events": six counts, each on
    /// a line of its own, in any order beside keys a later kernel adds).
    #[test]
    fn each_count_is_read_by_its_key_and_a_key_unknown_is_passed_over() {
        assert_eq!(
            read(BOUND),
            Ok(MemoryEvents {
                low: 0,
                high: 0,
                max: 4_679_672,
                oom: 4,
                oom_kill: 1,
                oom_group_kill: 0,
            })
        );
        let reordered = format!(
            "oom_group_kill 6\noom_kill 5\nsock_throttled 9\noom 4\nmax 3\nhigh 2\nlow {}\n",
            u64::MAX
        );
        assert_eq!(
            read(&reordered),
            Ok(MemoryEvents {
                low: u64::MAX,
                high: 2,
                max: 3,
                oom: 4,
                oom_kill: 5,
                oom_group_kill: 6,
            })
        );
        for (unread, key) in [
            ("", "low"),
            (
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
                "oom_group_kill",
            ),
            ("low 0\nlow 0\nhigh 0\n", "low"),
            ("low -1\n", "low"),
            ("low 0\nhigh  0\n", "high"),
            ("low 0\nhigh 0\nmax many\n", "max"),
            (
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_kill 1\noom_group_kill 0\n",
                "oom_kill",
            ),
        ] {
            assert_eq!(read(unread), Err(Error(key)), "{unread:?}");
        }
        // `oom` is no prefix of the `oom_kill` line, nor `max` of another.
        assert_eq!(
            read("oom_kill 1\nlow 0\nhigh 0\nmax 0\noom_group_kill 0\n"),
            Err(Error("oom"))
        );
        assert_eq!(
            Error("oom").to_string(),
            "it says no `oom` as one count, once"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// specification (any counts the kernel writes, in the kernel's
        /// order, are read as written).
        #[test]
        fn any_counts_the_kernel_could_write_are_read_as_written(
            counts in any::<[u64; 6]>(),
        ) {
            let [low, high, max, oom, oom_kill, oom_group_kill] = counts;
            let text = format!(
                "low {low}\nhigh {high}\nmax {max}\noom {oom}\noom_kill {oom_kill}\n\
                 oom_group_kill {oom_group_kill}\n"
            );
            prop_assert_eq!(
                read(&text),
                Ok(MemoryEvents { low, high, max, oom, oom_kill, oom_group_kill })
            );
        }
    }
}
