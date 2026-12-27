// SPDX-License-Identifier: Apache-2.0

//! Processor time, as the kernel accounts it in clock ticks (`USER_HZ`):
//! what `atomos test` counts the processors a host has to spare by, two
//! readings apart (rule 3.3, roadmap M0.146).
//!
//! - [`read`]: the whole machine's, the `cpu` line that opens `/proc/stat`
//!   (`proc_stat(5)`), split into the ticks the processors ran something
//!   and the ticks they had nothing to run. A processor stalled on storage
//!   (`iowait`) is counted with the idle: it would have run anything that
//!   was ready. Time given to a virtual machine (`guest`, `guest_nice`) is
//!   left out, as the kernel has already counted it under `user` and
//!   `nice`; `steal`, the time the hypervisor ran something else on the
//!   processor, is counted as busy, since nothing of this machine's could
//!   run then.
//! - [`spent`]: one process's, from its `/proc/<pid>/stat`
//!   (`proc_pid_stat(5)`) -- its own user and system time and that of the
//!   children it has reaped, so that what a run started and waited for is
//!   its own too.

/// The processors' time, in clock ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ticks {
    /// The time they ran something.
    pub busy: u64,
    /// The time they had nothing to run.
    pub idle: u64,
}

/// The processors' time `stat`, the text of `/proc/stat`, says: its first
/// line, `cpu`, spaces, and eight counts or more, each separated by a space
/// and written as the kernel writes one -- decimal digits, no leading
/// nought but for nought itself. None where the first line is not that, or
/// the busy or the idle time is more than a `u64` holds.
#[must_use]
pub fn read(stat: &str) -> Option<Ticks> {
    let mut words = stat.lines().next()?.split(' ');
    if words.next()? != "cpu" {
        return None;
    }
    let mut counts = words.skip_while(|word| word.is_empty()).map(|word| {
        word.parse::<u64>()
            .ok()
            .filter(|count| count.to_string() == word)
    });
    let mut next = || counts.next().flatten();
    let [user, nice, system, idle, iowait, irq, softirq, steal] = [
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
    ];
    Some(Ticks {
        busy: [nice, system, irq, softirq, steal]
            .into_iter()
            .try_fold(user, u64::checked_add)?,
        idle: idle.checked_add(iowait)?,
    })
}

/// The processor time a process spent, with the children it reaped, by
/// `stat`, the text of its `/proc/<pid>/stat`: the sum of `utime`, `stime`,
/// `cutime` and `cstime`, fields 14 to 17 -- counted after the parenthesis
/// that closes the command's name, which may hold spaces and parentheses of
/// its own. None where those four fields are not counts written as the
/// kernel writes one, or their sum is more than a `u64` holds.
#[must_use]
pub fn spent(stat: &str) -> Option<u64> {
    let after = stat.get(stat.rfind(')')? + 1..)?;
    // After the name, a space and then the state, field 3: utime, field
    // 14, is the thirteenth word, the empty one before the state first.
    after
        .split(' ')
        .skip(12)
        .take(4)
        .map(|word| {
            word.parse::<u64>()
                .ok()
                .filter(|count| count.to_string() == word)
        })
        .try_fold((0_u64, 0_usize), |(sum, read), count| {
            Some((sum.checked_add(count?)?, read + 1))
        })
        .filter(|(_, read)| *read == 4)
        .map(|(sum, _)| sum)
}

#[cfg(test)]
mod tests {
    use super::{Ticks, read, spent};

    /// Requirement rule 3.3 (roadmap M0.146): the processors' time is the
    /// first line's counts, busy and idle as `proc_stat(5)` divides them.
    /// Technique: partition of the first line -- the kernel's own text, with
    /// its guests' counts and without them; another line first; fewer than
    /// eight counts; a count written otherwise than the kernel writes one --
    /// and the boundary of a sum too large to hold. Oracle: `proc_stat(5)`
    /// and the text of a build VM's file of 2026-12-26, added by hand.
    #[test]
    fn the_processors_time_is_the_first_line_busy_and_idle() {
        let stat = "cpu  14590110 100603076 20256751 125343485 1008571 0 407054 0 3256838 9186\n\
                    cpu0 227969 1571923 316511 1958491 15759 0 6360 0 50888 143\n\
                    intr 1 2 3\nbtime 1798250000\n";
        assert_eq!(
            read(stat),
            Some(Ticks {
                busy: 14_590_110 + 100_603_076 + 20_256_751 + 407_054,
                idle: 125_343_485 + 1_008_571,
            })
        );
        assert_eq!(
            read("cpu 1 2 3 4 5 6 7 8\n"),
            Some(Ticks {
                busy: 1 + 2 + 3 + 6 + 7 + 8,
                idle: 4 + 5,
            })
        );
        assert_eq!(read("cpu 0 0 0 0 0 0 0 0"), Some(Ticks::default()));
        for written in [
            "cpu0 1 2 3 4 5 6 7 8\n",
            "intr 1\ncpu 1 2 3 4 5 6 7 8\n",
            "cpu 1 2 3 4 5 6 7\n",
            "cpu 1 2 3 4 5 6 7 08\n",
            "cpu 1 2 3 4 5 6 7 +8\n",
            "cpu 1 2 3 4 5 6 7 -8\n",
            "cpu 1 2 3 4 5 6 7  8\n",
            "cpu\t1 2 3 4 5 6 7 8\n",
            " cpu 1 2 3 4 5 6 7 8\n",
            "cpu 1 2 3 4 5 6 7 x\n",
            "",
        ] {
            assert_eq!(read(written), None, "{written:?}");
        }
        let most = u64::MAX;
        assert_eq!(
            read(&format!("cpu {most} 0 0 0 0 0 0 0")),
            Some(Ticks {
                busy: most,
                idle: 0
            })
        );
        assert_eq!(read(&format!("cpu {most} 1 0 0 0 0 0 0")), None);
        assert_eq!(read(&format!("cpu 0 0 0 {most} 1 0 0 0")), None);
    }

    /// Requirement rule 3.3 (roadmap M0.146): a process's processor time is
    /// its own and its reaped children's, user and system. Technique:
    /// partition of the line -- the kernel's own text, a name holding
    /// spaces and parentheses, too few fields, a count written otherwise
    /// -- and the boundary of a sum too large to hold. Oracle:
    /// `proc_pid_stat(5)`'s fields 14 to 17, added by hand.
    #[test]
    fn a_process_s_time_is_its_own_and_its_reaped_children_s() {
        let fields = |utime: &str, rest: &str| {
            format!(
                "S 1 3906763 3906763 0 -1 4194560 2786 1440 0 0 {utime} 12 {rest} 20 0 1 0 \
                 1798309050 9617408 1065 18446744073709551615\n"
            )
        };
        let stat = format!("3906764 (atomos) {}", fields("40", "300 7"));
        assert_eq!(spent(&stat), Some(40 + 12 + 300 + 7));
        let named = format!("7 (a (b) c) {}", fields("1", "2 3"));
        assert_eq!(
            spent(&named),
            Some(1 + 12 + 2 + 3),
            "the last parenthesis closes it"
        );
        for written in [
            format!("7 (atomos) {}", fields("01", "2 3")),
            format!("7 (atomos) {}", fields("-1", "2 3")),
            format!("7 (atomos) {}", fields("x", "2 3")),
            "7 (atomos) S 1 2 3 4 5 6 7 8 9 10 11 12 13\n".to_owned(),
            "7 atomos S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n".to_owned(),
            String::new(),
        ] {
            assert_eq!(spent(&written), None, "{written:?}");
        }
        let most = u64::MAX;
        let full = format!(
            "7 (atomos) {}",
            fields(&most.to_string(), "0 0").replace(" 12 ", " 0 ")
        );
        assert_eq!(spent(&full), Some(most));
        let over = format!("7 (atomos) {}", fields(&most.to_string(), "0 0"));
        assert_eq!(spent(&over), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement rule 3.3 (roadmap M0.146): any counts the kernel
        /// writes, with its guests' after them, are read as their sums.
        /// Technique: random counts of the eight fields, each below an
        /// eighth of the most a count holds, and of the two after them.
        /// Oracle: the sums, by `proc_stat(5)`'s division.
        #[test]
        fn any_counts_the_kernel_writes_are_read_as_their_sums(
            counts in proptest::array::uniform8(0..u64::MAX / 8),
            guests in proptest::array::uniform2(0..u64::MAX),
        ) {
            let [user, nice, system, idle, iowait, irq, softirq, steal] = counts;
            let stat = format!(
                "cpu  {}\ncpu0 1 1 1 1 1 1 1 1\n",
                counts.iter().chain(&guests).map(u64::to_string).collect::<Vec<_>>().join(" ")
            );
            proptest::prop_assert_eq!(
                read(&stat),
                Some(Ticks {
                    busy: user + nice + system + irq + softirq + steal,
                    idle: idle + iowait,
                })
            );
        }
    }
}
