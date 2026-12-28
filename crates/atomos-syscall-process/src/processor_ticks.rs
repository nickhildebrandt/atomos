// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The ticks the machine's processors spent since its start, as the
//! kernel's `/proc/stat` counts them (proc(5)): its first line, `cpu`, every
//! processor's time in each state added up, and a line `cpu<N>` for each
//! processor online, and what it accounts them to: the steal and each
//! processor's whole account. The one reader of them in atomos -- what
//! `atomos test` reads its host's idle processors and its load by
//! (`atomos_hardware::free`), the test daemon what a virtual machine's host
//! took (`atomos_hardware::taken`), and the
//! CI's driver the bench's share of the machine, the `budgets` stage's
//! wait for a quiet machine and a run's load per core by -- here, beneath
//! atomos-syscall, so that the driver links it while the product does not
//! build (decision 0200).
//!
//! The counts are ticks of `USER_HZ`; what a tick is in seconds is the
//! caller's. Nothing here is a system call: the caller reads the file and
//! hands its text, so that a test hands its own.

/// The ticks the processors spent, as `/proc/stat` counts them since the
/// machine's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticks {
    /// Every processor's ticks in every state but idle and the wait for
    /// input and output, added up: user, nice, system, interrupt, soft
    /// interrupt and stolen time -- a guest's time is within the user's
    /// already.
    pub busy: u64,
    /// Every processor's ticks in every state, added up.
    pub all: u64,
    /// The processors counted: the lines `cpu<N>`, one each online.
    pub processors: u64,
}

/// The ticks the text of `/proc/stat` says: its first line, `cpu`, and its
/// user, nice, system, idle, input and output, interrupt, soft interrupt
/// and stolen time, each a decimal number as the kernel writes one; and a
/// processor a line `cpu<N>`. None where the first line is not of that
/// form, its sums pass `u64`, or it names no processor.
#[must_use]
pub fn read(stat: &str) -> Option<Ticks> {
    let mut lines = stat.lines();
    let ("cpu", [user, nice, system, idle, waiting, interrupt, soft, stolen]) =
        states(lines.next()?)?
    else {
        return None;
    };
    let busy = [nice, system, interrupt, soft, stolen]
        .into_iter()
        .try_fold(user, u64::checked_add)?;
    let all = busy.checked_add(idle)?.checked_add(waiting)?;
    let processors = lines
        .filter(|line| {
            line.strip_prefix("cpu")
                .and_then(|rest| rest.split(' ').next())
                .is_some_and(|number| decimal(number).is_some())
        })
        .count();
    let processors = u64::try_from(processors).ok().filter(|count| *count > 0)?;
    Some(Ticks {
        busy,
        all,
        processors,
    })
}

/// What `/proc/stat` accounts the processors' time to: their steal
/// together, and each processor's whole account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounted {
    /// The time a hypervisor kept a runnable processor of the machine from
    /// running, every processor's together -- the first line's eighth
    /// count, `steal` -- in ticks of `USER_HZ`.
    pub steal: u64,
    /// Each processor by its number, the line `cpu<N>`, with every tick the
    /// kernel accounted it in any state: user, nice, system, idle, the wait
    /// for input and output, interrupt, soft interrupt and steal -- a
    /// guest's time is within the user's already, and is not counted twice.
    /// What the clock advanced by and this did not is time the processor
    /// was accounted to nothing: it did not run.
    pub each: Vec<(usize, u64)>,
}

/// What the text of `/proc/stat` accounts ([`Accounted`]): its first line,
/// `cpu`, and every line `cpu<N>`, each of eight counts or more. None where
/// the first line is not of that form, a processor's line is not, two
/// lines name one processor, or no line names one.
#[must_use]
pub fn accounted(stat: &str) -> Option<Accounted> {
    let mut lines = stat.lines();
    let ("cpu", [.., steal]) = states(lines.next()?)? else {
        return None;
    };
    let mut each: Vec<(usize, u64)> = Vec::new();
    for line in lines {
        let Some(number) = line
            .strip_prefix("cpu")
            .and_then(|rest| rest.split(' ').next())
            .and_then(decimal)
        else {
            continue;
        };
        let (_, counts) = states(line)?;
        let number = usize::try_from(number).ok()?;
        if each.iter().any(|(known, _)| *known == number) {
            return None;
        }
        let all = counts.into_iter().try_fold(0_u64, u64::checked_add)?;
        each.push((number, all));
    }
    (!each.is_empty()).then_some(Accounted { steal, each })
}

/// A line of `/proc/stat`'s processors, its name and its first eight
/// counts -- user, nice, system, idle, the wait for input and output,
/// interrupt, soft interrupt and steal -- where it has them: the kernel
/// writes `guest` and `guest_nice` after them, which are within `user` and
/// `nice`.
fn states(line: &str) -> Option<(&str, [u64; 8])> {
    let mut fields = line.split(' ').filter(|field| !field.is_empty());
    let name = fields.next()?;
    let numbers: Vec<u64> = fields.take(8).map(decimal).collect::<Option<_>>()?;
    Some((name, numbers.try_into().ok()?))
}

/// A decimal number as the kernel writes one: digits alone, without a
/// sign, a leading zero only for zero itself.
/// The tasks the scheduler holds now, as `/proc/stat` counts them on its
/// lines `procs_running` (running or waiting to run) and `procs_blocked`
/// (waiting for input and output to end), in that order. None where either
/// line is missing, said twice or no decimal count.
#[must_use]
pub fn tasks(stat: &str) -> Option<(u64, u64)> {
    let count = |key: &str| {
        let mut said = stat
            .lines()
            .filter_map(|line| line.strip_prefix(key)?.strip_prefix(' '));
        match (said.next(), said.next()) {
            (Some(count), None) => decimal(count),
            _ => None,
        }
    };
    Some((count("procs_running")?, count("procs_blocked")?))
}

fn decimal(text: &str) -> Option<u64> {
    let plain = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    //! The reader held to proc(5)'s `/proc/stat`, by partition, at its
    //! bounds and by property.

    use proptest::prelude::*;

    use super::{Accounted, Ticks, accounted, read, tasks};

    /// `/proc/stat` as a kernel of 6.12 writes it on a machine of two
    /// processors, cut after them.
    const STAT: &str = "cpu  4705 356 584 3699 23 23 0 0 0 0\n\
                        cpu0 1393 280 307 1859 8 21 0 0 0 0\n\
                        cpu1 3312 76 277 1840 15 2 0 0 0 0\n\
                        intr 114930548 113199788 3 0 5 263 0 0 0 1 0 0 0 0 0 0 0\n";

    /// Verifies: REQ-SYSCALL-7, REQ-TEST-852. Technique: partition (a machine's file, a
    /// line of the sum alone, another processor's line first, a field of
    /// words, too few fields, a leading zero, no processor) and boundary
    /// (sums past `u64`, busy and in all). Oracle: specification -- proc(5),
    /// `/proc/stat`'s `cpu` line and its `cpu<N>` lines.
    #[test]
    fn the_ticks_are_every_state_s_busy_all_but_idle_and_waiting_and_a_line_each_processor() {
        assert_eq!(
            read(STAT),
            Some(Ticks {
                busy: 4705 + 356 + 584 + 23,
                all: 4705 + 356 + 584 + 3699 + 23 + 23,
                processors: 2,
            })
        );
        // The guest's times past the eighth field are the user's already.
        assert_eq!(
            read("cpu 1 0 0 0 0 0 0 0 99 99\ncpu0 1 0 0 0 0 0 0 0 0 0\n"),
            Some(Ticks {
                busy: 1,
                all: 1,
                processors: 1
            })
        );
        for not in [
            "",
            "cpu  1 2 3 4 5 6 7 8\n",
            "cpu  1 2 3 4 5 6 7 8\ncpufreq 1\ncpux 1\n",
            "cpu0 1 2 3 4 5 6 7 8\ncpu 1 2 3 4 5 6 7 8\n",
            "cpu 1 2 3\ncpu0 1 2 3\n",
            "cpu 1 2 3 x 5 6 7 8\ncpu0 1\n",
            "cpu 01 2 3 4 5 6 7 8\ncpu0 1\n",
            "cpu +1 2 3 4 5 6 7 8\ncpu0 1\n",
            "cpu 18446744073709551615 1 0 0 0 0 0 0\ncpu0 1\n",
            "cpu 1 0 0 18446744073709551615 0 0 0 0\ncpu0 1\n",
        ] {
            assert_eq!(read(not), None, "{not:?}");
        }
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition (a machine's file,
    /// either line missing, said twice, or no decimal count). Oracle:
    /// specification -- proc(5), `/proc/stat`'s `procs_running` and
    /// `procs_blocked`.
    #[test]
    fn the_scheduler_s_tasks_are_its_two_lines_each_said_once() {
        let stat = format!("{STAT}ctxt 99\nprocesses 4242\nprocs_running 2\nprocs_blocked 231\n");
        assert_eq!(tasks(&stat), Some((2, 231)));
        for not in [
            "procs_running 2\n",
            "procs_blocked 1\n",
            "procs_running x\nprocs_blocked 1\n",
            "procs_running 1\nprocs_running 1\nprocs_blocked 1\n",
            "procs_running 01\nprocs_blocked 1\n",
        ] {
            assert_eq!(tasks(not), None, "{not:?}");
        }
    }

    /// Verifies: REQ-TEST-894 -- what the host took is read from the
    /// steal and from each processor's whole account, or not at all.
    /// Technique: partition of `/proc/stat`'s text -- as a kernel writes
    /// it; its first line no `cpu` line, or cut; a processor's line cut;
    /// one processor named twice; counts past what a sum holds; no
    /// processor. Oracle: `proc_stat(5)`.
    #[test]
    fn the_processors_are_accounted_whole_or_not_at_all() {
        assert_eq!(
            accounted(STAT),
            Some(Accounted {
                steal: 0,
                each: vec![(0, 3868), (1, 5522)],
            })
        );
        let cut = "cpu0 1 2 3\n";
        let twice = "cpu0 1 1 1 1 1 1 1 1\ncpu0 1 1 1 1 1 1 1 1\n";
        let past = "cpu0 18446744073709551615 1 0 0 0 0 0 0\n";
        for refused in [
            format!("intr 1\n{STAT}"),
            "cpu  1 2\ncpu0 1 1 1 1 1 1 1 1\n".to_owned(),
            format!("cpu  0 0 0 0 0 0 0 0\n{cut}"),
            format!("cpu  0 0 0 0 0 0 0 0\n{twice}"),
            format!("cpu  0 0 0 0 0 0 0 0\n{past}"),
            "cpu  0 0 0 0 0 0 0 9\nintr 1\n".to_owned(),
            String::new(),
        ] {
            assert_eq!(accounted(&refused), None, "{refused:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-7, REQ-TEST-852. Technique: property. Oracle:
        /// specification (any counts the kernel could write are read as
        /// their sums, and every processor's line counted).
        #[test]
        fn any_counts_the_kernel_could_write_are_read_as_their_sums(
            states in any::<[u32; 8]>(),
            processors in 1_usize..64,
        ) {
            let [user, nice, system, idle, waiting, interrupt, soft, stolen] =
                states.map(u64::from);
            let each = (0..processors).fold(String::new(), |mut each, cpu| {
                each.push_str("cpu");
                each.push_str(&cpu.to_string());
                each.push_str(" 0 0 0 0 0 0 0 0\n");
                each
            });
            let text = format!(
                "cpu  {user} {nice} {system} {idle} {waiting} {interrupt} {soft} {stolen} 0 0\n{each}"
            );
            let busy = user + nice + system + interrupt + soft + stolen;
            prop_assert_eq!(
                read(&text),
                Some(Ticks {
                    busy,
                    all: busy + idle + waiting,
                    processors: u64::try_from(processors).expect("a count"),
                })
            );
        }
    }
}
