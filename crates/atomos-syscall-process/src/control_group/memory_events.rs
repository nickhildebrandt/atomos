// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A group's `memory.events`: how often the group and those beneath it met
//! the bounds of its memory, counted since it was made -- a flat-keyed
//! file, a line `<key> <count>` for each event, whose change the kernel
//! notifies to a reader waiting on it (`POLLPRI`, and inotify's
//! `IN_MODIFY`). The kernel's `Documentation/admin-guide/cgroup-v2.rst`,
//! "memory.events": `low`, `high`, `max`, `oom` and `oom_kill`, which every
//! kernel atomos runs writes; the keys later kernels add are passed over.

/// Why a text is no `memory.events` this reader can take: one of its five
/// keys is missing or no count. The kernel never writes it so, and a test
/// or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it says no `{0}` as one count")]
pub struct Error(&'static str);

/// How often a group met the bounds of its memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryEvents {
    /// Reclaimed below its protection (`memory.low`) though it held less
    /// than it, as the machine was short of memory (`low`).
    pub low: u64,
    /// Held back over `memory.high`, its processes made to reclaim and
    /// slowed down (`high`).
    pub high: u64,
    /// At `memory.max`, about to be refused memory (`max`).
    pub max: u64,
    /// Out of memory at its bound: reclaim found nothing to take (`oom`).
    pub oom: u64,
    /// A process of it killed by the out-of-memory killer (`oom_kill`).
    pub oom_kill: u64,
}

/// The events `text` says ([`MemoryEvents`]), each from its first line.
///
/// # Errors
///
/// An [`Error`] naming the first of the five keys it does not say as one
/// count.
pub fn read(text: &str) -> Result<MemoryEvents, Error> {
    let count = |key: &'static str| super::counted(text, key).ok_or(Error(key));
    Ok(MemoryEvents {
        low: count("low")?,
        high: count("high")?,
        max: count("max")?,
        oom: count("oom")?,
        oom_kill: count("oom_kill")?,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition and
    //! by property.

    use proptest::prelude::*;

    use super::{Error, MemoryEvents, read};

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst, "memory.events", as Linux 6.12 writes it for a group
    /// squeezed to its bound, `oom_group_kill` and `sock_throttled` among
    /// the keys later kernels add).
    #[test]
    fn a_group_s_memory_events_are_its_five_counts_whatever_else_it_says() {
        let written = "low 0\nhigh 0\nmax 731\noom 2\noom_kill 2\noom_group_kill 0\n";
        assert_eq!(
            read(written),
            Ok(MemoryEvents {
                low: 0,
                high: 0,
                max: 731,
                oom: 2,
                oom_kill: 2,
            })
        );
        let later = "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 0\nsock_throttled 9\n";
        assert_eq!(read(later).map(|events| events.oom_kill), Ok(5));
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition, boundary. Oracle:
    /// specification (a key only beginning as another is not it).
    #[test]
    fn a_missing_or_uncountable_event_is_refused_by_name() {
        for (unread, key) in [
            ("", "low"),
            ("low 0\nhigh 0\nmax 0\noom_kill 1\n", "oom"),
            (
                "low 0\nhigh 0\nmax 0\noom 0\noom_group_kill 1\n",
                "oom_kill",
            ),
            ("low 0\nhigh -1\n", "high"),
            ("low 0\nhigh 0\nmax 18446744073709551616\n", "max"),
        ] {
            assert_eq!(read(unread), Err(Error(key)), "{unread:?}");
        }
        assert_eq!(Error("oom").to_string(), "it says no `oom` as one count");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// specification (any counts in the kernel's order read as written).
        #[test]
        fn any_events_the_kernel_could_write_are_read_as_written(counts in any::<[u64; 5]>()) {
            let text = format!(
                "low {}\nhigh {}\nmax {}\noom {}\noom_kill {}\n",
                counts[0], counts[1], counts[2], counts[3], counts[4]
            );
            prop_assert_eq!(
                read(&text),
                Ok(MemoryEvents {
                    low: counts[0],
                    high: counts[1],
                    max: counts[2],
                    oom: counts[3],
                    oom_kill: counts[4],
                })
            );
        }
    }
}
