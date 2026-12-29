// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/stat` (`proc_stat(5)`): the processors' times since boot, all of
//! them together and each on its own, and when the machine booted (`btime`,
//! which a process's start is counted from); its other lines are passed
//! over.
//!
//! A processor's time is busy or idle. Idle is the `idle` and `iowait`
//! columns -- a processor waiting for storage could run something else --
//! and busy is `user`, `nice`, `system`, `irq`, `softirq` and `steal`, the
//! time a hypervisor gave another guest. `guest` and `guest_nice` are
//! already inside `user` and `nice` (the kernel's `account_guest_time`), so
//! adding them would count a virtual machine's time twice.

use super::{Error, fields, lines, number};

/// One processor's times, or all of theirs together, in clock ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ticks {
    /// The time it ran something.
    pub busy: u64,
    /// The time it had nothing to run.
    pub idle: u64,
}

impl Ticks {
    /// Its whole time.
    #[must_use]
    pub(crate) const fn total(self) -> u64 {
        self.busy.saturating_add(self.idle)
    }
}

/// What the file says of the processors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpus {
    /// All of them together (the `cpu` line).
    pub total: Ticks,
    /// Each online one (the `cpuN` lines), in the order of their numbers.
    pub each: Vec<Ticks>,
    /// When the machine booted, in seconds since the epoch (the `btime`
    /// line).
    pub boot: u64,
}

/// The file, as an error names it.
const FILE: &str = "/proc/stat";

/// Reads the file.
///
/// # Errors
///
/// [`Error::Malformed`] where it has no `cpu` or `btime` line, a
/// processor's line is not eight counts or more, or `btime` no number.
pub fn read(written: &[u8]) -> Result<Cpus, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let mut total = None;
    let mut boot = None;
    let mut each = Vec::new();
    for line in lines(written) {
        let mut parts = fields(line);
        let Some(key) = parts.next() else { continue };
        if key == b"btime" {
            boot = Some(
                parts
                    .next()
                    .and_then(number::<u64>)
                    .ok_or_else(|| malformed("its boot time is no number"))?,
            );
        } else if key == b"cpu" {
            total =
                Some(ticks(parts).ok_or_else(|| malformed("a processor's line is not its times"))?);
        } else if let Some(index) = key.strip_prefix(b"cpu") {
            let index: usize =
                number(index).ok_or_else(|| malformed("a processor's number is no number"))?;
            let times =
                ticks(parts).ok_or_else(|| malformed("a processor's line is not its times"))?;
            each.push((index, times));
        }
    }
    each.sort_by_key(|(index, _)| *index);
    Ok(Cpus {
        total: total.ok_or_else(|| malformed("it has no cpu line"))?,
        each: each.into_iter().map(|(_, times)| times).collect(),
        boot: boot.ok_or_else(|| malformed("it has no btime line"))?,
    })
}

/// A processor's columns as its busy and idle time: `user`, `nice`,
/// `system`, `idle`, `iowait`, `irq`, `softirq` and `steal`, the ones after
/// them passed over.
fn ticks<'a>(parts: impl Iterator<Item = &'a [u8]>) -> Option<Ticks> {
    let columns = parts.map(number::<u64>).collect::<Option<Vec<u64>>>()?;
    let [user, nice, system, idle, iowait, irq, softirq, steal, ..] = columns[..] else {
        return None;
    };
    Some(Ticks {
        busy: [user, nice, system, irq, softirq, steal]
            .into_iter()
            .try_fold(0_u64, u64::checked_add)?,
        idle: idle.checked_add(iowait)?,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::subsequence;
    use proptest::strategy::Strategy as _;

    use super::{Cpus, Error, Ticks, read};

    /// The file of a machine of two processors, as Linux 6.12 writes it.
    const WRITTEN: &[u8] = b"cpu  100 5 50 1000 20 3 2 1 7 0\n\
cpu0 60 2 30 500 10 2 1 1 7 0\n\
cpu1 40 3 20 500 10 1 1 0 0 0\n\
intr 12345 0 0\n\
ctxt 99999\n\
btime 1766300000\n\
processes 4242\n\
procs_running 2\n\
procs_blocked 0\n\
softirq 1 2 3\n";

    #[test]
    fn the_processors_times_and_the_boot_are_read() {
        assert_eq!(
            read(WRITTEN).expect("a file"),
            Cpus {
                total: Ticks {
                    busy: 161,
                    idle: 1020,
                },
                each: vec![
                    Ticks {
                        busy: 96,
                        idle: 510
                    },
                    Ticks {
                        busy: 65,
                        idle: 510
                    }
                ],
                boot: 1_766_300_000,
            }
        );
        assert_eq!(Ticks { busy: 1, idle: 2 }.total(), 3);
        assert_eq!(
            Ticks {
                busy: u64::MAX,
                idle: 2
            }
            .total(),
            u64::MAX
        );
    }

    #[test]
    fn a_processor_offline_leaves_a_gap_and_the_order_is_by_number() {
        let written =
            b"cpu 2 0 0 2 0 0 0 0\ncpu3 1 0 0 1 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0\nbtime 5\n\n";
        let read = read(written).expect("a file");
        assert_eq!(read.each.len(), 2);
        assert_eq!(read.total, Ticks { busy: 2, idle: 2 });
    }

    #[test]
    fn a_file_without_its_lines_is_refused_with_why() {
        let text = String::from_utf8_lossy(WRITTEN);
        for (written, why) in [
            (text.replace("cpu  ", "x "), "it has no cpu line"),
            (text.replace("btime", "bootime"), "it has no btime line"),
            (
                text.replace("btime 1766300000", "btime x"),
                "its boot time is no number",
            ),
            (
                text.replace("btime 1766300000", "btime"),
                "its boot time is no number",
            ),
            (
                text.replace("cpu  100 5 50 1000 20 3 2 1 7 0", "cpu 1 2"),
                "a processor's line is not its times",
            ),
            (
                text.replace("cpu1 40", "cpu1 x"),
                "a processor's line is not its times",
            ),
            (
                text.replace("cpu1 ", "cpux "),
                "a processor's number is no number",
            ),
            (
                text.replace("cpu1 40", "cpu1 18446744073709551615"),
                "a processor's line is not its times",
            ),
            (
                text.replace(
                    "cpu1 40 3 20 500 10",
                    "cpu1 40 3 20 18446744073709551615 10",
                ),
                "a processor's line is not its times",
            ),
        ] {
            assert_eq!(
                read(written.as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/stat",
                    why
                }),
                "{written}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_processors_are_in_the_order_of_their_numbers_whatever_the_file_s(
            lines in subsequence((0_u64..8).collect::<Vec<_>>(), 0..=8).prop_shuffle(),
        ) {
            let each = lines
                .iter()
                .map(|number| format!("cpu{number} {number} 0 0 0 0 0 0 0\n"))
                .collect::<Vec<String>>()
                .concat();
            let written = format!("cpu 1 0 0 1 0 0 0 0\nbtime 1\n{each}");
            let mut sorted = lines.clone();
            sorted.sort_unstable();
            let busy: Vec<u64> = read(written.as_bytes()).expect("a file").each.iter().map(|times| times.busy).collect();
            prop_assert_eq!(busy, sorted);
        }
    }
}
