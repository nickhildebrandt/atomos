// SPDX-License-Identifier: Apache-2.0

//! The machine's figures of waiting beside its use, read from proc(5) and
//! the processors' frequency scaling (roadmap M7.93): the load beside the
//! runnable count ([`Load`], [`Scheduler`]) -- the load counts every task
//! that runs, waits to run or waits uninterruptibly in the kernel, so a
//! load far above the runnable count is a machine that waits rather than
//! computes, which pressure does not always see (a task in `D` on a file
//! system's reservation or a lock is no I/O stall); what reclaim cost
//! ([`Reclaim`], `/proc/vmstat`): processes made to reclaim themselves,
//! pages read back soon after they were taken, swap, compaction; and each
//! frequency policy's clock against the hardware's most ([`Frequency`]): a
//! processor held below what it can. The policy's own limits are
//! `atomos-power`'s to read and say (decision 0202).
//!
//! How often the processors throttled for heat or power is
//! [`crate::throttling`]'s, the one reader of those counters.
//!
//! What a reading costs is measurement 0464's: these files and the
//! machine's other readers of waiting together, 0.96 to 1.2 ms on a build
//! VM of 64 processors.

use std::path::Path;

use crate::kernel_file::{self, Error, Unlike};
use crate::sysfs;

/// The most `/proc/loadavg` says.
const LOADAVG_BOUND: usize = 128;

/// The most `/proc/stat` says: a line per processor and the interrupts'
/// counts, which grow with the machine.
const STAT_BOUND: usize = 1 << 20;

/// The most `/proc/vmstat` says: some 200 counters.
const VMSTAT_BOUND: usize = 64 << 10;

/// The most a frequency file says.
const FREQUENCY_BOUND: usize = 32;

/// The load: how many tasks, on average, ran, waited to run or waited
/// uninterruptibly, over the last one, five and fifteen minutes, in
/// hundredths (`/proc/loadavg`, proc(5)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Load {
    /// Over the last minute.
    pub one: u64,
    /// Over the last five minutes.
    pub five: u64,
    /// Over the last fifteen minutes.
    pub fifteen: u64,
    /// The tasks the scheduler knows in all.
    pub entities: u64,
}

impl Load {
    /// What the last minute's load holds beyond the tasks runnable now, in
    /// hundredths: on average, the tasks that waited in the kernel rather
    /// than ran or waited to run -- nought where the load is below the
    /// runnable count.
    #[must_use]
    pub const fn excess(&self, scheduler: &Scheduler) -> u64 {
        self.one
            .saturating_sub(scheduler.running.saturating_mul(100))
    }
}

/// The load `text` says, as `/proc/loadavg` writes it: three averages with
/// two decimals, the runnable and the known tasks as `<runnable>/<all>`,
/// the last process's ID.
///
/// # Errors
///
/// What is not that form, said.
pub fn read_load(text: &str) -> Result<Load, Unlike> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let words: Vec<&str> = line.split(' ').collect();
    let [one, five, fifteen, tasks, last] = words.as_slice() else {
        return Err(format!("it has {} words, not five", words.len()).into());
    };
    let average = |word: &str| {
        let (whole, hundredths) = word.split_once('.')?;
        let digits =
            |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        if !digits(whole) || hundredths.len() != 2 || !digits(hundredths) {
            return None;
        }
        kernel_file::count::<u64>(whole)?
            .checked_mul(100)?
            .checked_add(kernel_file::count(hundredths)?)
    };
    let refused = |what: &str, word: &str| {
        format!("its {what} `{}` is not the kernel's", word.escape_debug())
    };
    let (_, entities) = tasks
        .split_once('/')
        .filter(|(runnable, _)| kernel_file::count::<u64>(runnable).is_some())
        .ok_or_else(|| refused("tasks", tasks))?;
    if kernel_file::count::<u32>(last).is_none() {
        return Err(refused("last ID", last).into());
    }
    Ok(Load {
        one: average(one).ok_or_else(|| refused("average", one))?,
        five: average(five).ok_or_else(|| refused("average", five))?,
        fifteen: average(fifteen).ok_or_else(|| refused("average", fifteen))?,
        entities: kernel_file::count(entities).ok_or_else(|| refused("tasks", tasks))?,
    })
}

/// The machine's load (`/proc/loadavg`, under `root`).
///
/// # Errors
///
/// What reading it met; [`Error::Malformed`] where it is not
/// [`read_load`]'s form.
pub fn load(root: &Path) -> Result<Load, Error> {
    let path = root.join("proc/loadavg");
    read_load(&kernel_file::read(&path, LOADAVG_BOUND)?).map_err(|why| Error::malformed(&path, why))
}

/// The tasks the scheduler holds now (`/proc/stat`'s `procs_running` and
/// `procs_blocked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scheduler {
    /// Running or waiting to run.
    pub running: u64,
    /// Waiting for I/O to end (`procs_blocked`): a task in `D` on a lock or
    /// a file system's room is not one.
    pub blocked: u64,
}

/// The scheduler's counts `text` says, as `/proc/stat` writes them: a line
/// `procs_running <n>` and a line `procs_blocked <n>` among the others.
///
/// # Errors
///
/// The line that is missing or no count, named.
pub fn read_scheduler(text: &str) -> Result<Scheduler, Unlike> {
    let count = |key: &str| {
        atomos_syscall_process::control_group::counted(text, key)
            .ok_or_else(|| format!("it says no `{key}` as one count"))
    };
    Ok(Scheduler {
        running: count("procs_running")?,
        blocked: count("procs_blocked")?,
    })
}

/// The scheduler's counts now (`/proc/stat`, under `root`).
///
/// # Errors
///
/// What reading it met; [`Error::Malformed`] where it says neither count.
pub fn scheduler(root: &Path) -> Result<Scheduler, Error> {
    let path = root.join("proc/stat");
    read_scheduler(&kernel_file::read(&path, STAT_BOUND)?)
        .map_err(|why| Error::malformed(&path, why))
}

/// What reclaim cost the machine since it started (`/proc/vmstat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reclaim {
    /// Times a process had to reclaim memory itself before it got any,
    /// every zone's together (`allocstall_*`).
    pub stalls: u64,
    /// Pages scanned by processes reclaiming themselves (`pgscan_direct`).
    pub scanned_waiting: u64,
    /// Pages scanned by the kernel's own reclaim thread (`pgscan_kswapd`).
    pub scanned_in_background: u64,
    /// Anonymous pages read back soon after reclaim took them
    /// (`workingset_refault_anon`).
    pub refaulted_anonymous: u64,
    /// Pages of files read back soon after reclaim took them
    /// (`workingset_refault_file`).
    pub refaulted_file: u64,
    /// Pages read in from swap (`pswpin`).
    pub swapped_in: u64,
    /// Pages written out to swap (`pswpout`).
    pub swapped_out: u64,
    /// Times a process waited for memory to be compacted
    /// (`compact_stall`): none on a kernel without compaction.
    pub compaction_stalls: Option<u64>,
}

/// What `text` says reclaim cost, as `/proc/vmstat` writes it: a line
/// `<key> <count>` for each counter.
///
/// # Errors
///
/// The counter that is missing or no count, named; a text with no
/// `allocstall_` line at all.
pub fn read_reclaim(text: &str) -> Result<Reclaim, Unlike> {
    let count = |key: &str| {
        atomos_syscall_process::control_group::counted(text, key)
            .ok_or_else(|| format!("it says no `{key}` as one count"))
    };
    let mut stalls = None::<u64>;
    for line in text.lines().filter(|line| line.starts_with("allocstall_")) {
        let count = line
            .split_once(' ')
            .and_then(|(_, count)| kernel_file::count::<u64>(count))
            .ok_or_else(|| format!("`{}` is no count", line.escape_debug()))?;
        stalls = Some(stalls.unwrap_or(0).saturating_add(count));
    }
    let compaction_stalls = if text.lines().any(|line| line.starts_with("compact_stall ")) {
        Some(count("compact_stall")?)
    } else {
        None
    };
    Ok(Reclaim {
        stalls: stalls.ok_or("it says no `allocstall_` count")?,
        scanned_waiting: count("pgscan_direct")?,
        scanned_in_background: count("pgscan_kswapd")?,
        refaulted_anonymous: count("workingset_refault_anon")?,
        refaulted_file: count("workingset_refault_file")?,
        swapped_in: count("pswpin")?,
        swapped_out: count("pswpout")?,
        compaction_stalls,
    })
}

/// What reclaim cost the machine (`/proc/vmstat`, under `root`).
///
/// # Errors
///
/// What reading it met; [`Error::Malformed`] where it is not
/// [`read_reclaim`]'s form.
pub fn reclaim(root: &Path) -> Result<Reclaim, Error> {
    let path = root.join("proc/vmstat");
    read_reclaim(&kernel_file::read(&path, VMSTAT_BOUND)?)
        .map_err(|why| Error::malformed(&path, why))
}

/// A frequency policy's clock against the hardware's most, in kHz: the
/// processors it governs run at `current` and at most at `most`. Why they
/// run below it -- the policy's limits -- is `atomos-power`'s to say, the one
/// reader and writer of those files (decision 0202).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frequency {
    /// The policy's number (`policy<n>`).
    pub policy: u32,
    /// What the processors run at, as the driver last knew it
    /// (`scaling_cur_freq`).
    pub current: u64,
    /// The most the hardware runs at (`cpuinfo_max_freq`).
    pub most: u64,
}

/// Every frequency policy of the machine (under `root`,
/// `sys/devices/system/cpu/cpufreq/policy<n>`), in the order of their
/// numbers: none on a machine without frequency scaling, as a virtual
/// machine's.
///
/// # Errors
///
/// What reading a policy's files met; [`Error::Malformed`] where one says
/// no frequency in the kernel's form. A policy gone during the reading is
/// passed over, and so is one whose processors are all offline: Linux
/// keeps its directory and files and answers `EBUSY` (cpufreq.c, `show`),
/// [`Error::is_busy`].
pub fn frequencies(root: &Path) -> Result<Vec<Frequency>, Error> {
    let at = root.join("sys/devices/system/cpu/cpufreq");
    let entries = match std::fs::read_dir(&at) {
        Ok(entries) => entries,
        Err(source) => {
            let error = Error::of(&at, source);
            return if error.is_gone() {
                Ok(Vec::new())
            } else {
                Err(error)
            };
        }
    };
    let mut frequencies = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::of(&at, source))?;
        let Some(policy) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix("policy"))
            .and_then(kernel_file::count::<u32>)
        else {
            continue;
        };
        let read = policy_frequency(&entry.path(), policy);
        match read {
            Ok(frequency) => frequencies.push(frequency),
            Err(error) if error.is_gone() || error.is_busy() => {}
            Err(error) => return Err(error),
        }
    }
    frequencies.sort_by_key(|frequency| frequency.policy);
    Ok(frequencies)
}

/// The frequencies of policy `policy`, its files in `directory`.
fn policy_frequency(directory: &Path, policy: u32) -> Result<Frequency, Error> {
    let khz = |file: &str| -> Result<u64, Error> {
        let path = directory.join(file);
        let text = kernel_file::read(&path, FREQUENCY_BOUND)?;
        sysfs::count(&text).ok_or_else(|| {
            Error::malformed(
                &path,
                format!("`{}` is no frequency in kHz", text.escape_debug()),
            )
        })
    };
    Ok(Frequency {
        policy,
        current: khz("scaling_cur_freq")?,
        most: khz("cpuinfo_max_freq")?,
    })
}

#[cfg(test)]
mod tests {
    //! The readers held to the kernel's forms (proc(5); the cpufreq
    //! documentation, `Documentation/admin-guide/pm/cpufreq.rst`), on texts
    //! and stand-in trees.

    use proptest::prelude::*;

    use super::{
        Frequency, Load, Reclaim, Scheduler, frequencies, load, read_load, read_reclaim,
        read_scheduler, reclaim, scheduler,
    };
    use crate::kernel_file::Error;

    /// `/proc/vmstat` of a machine short of memory, its reclaim's counters
    /// among others, as Linux 6.12 writes them.
    const VMSTAT: &str = "nr_free_pages 8190\nworkingset_refault_anon 1200\n\
        workingset_refault_file 88000\npswpin 340\npswpout 9100\nallocstall_dma 0\n\
        allocstall_dma32 3\nallocstall_normal 410\nallocstall_movable 7\n\
        pgscan_kswapd 120000\npgscan_direct 56000\ncompact_stall 12\n";

    /// Verifies: REQ-OBSERVE-383, REQ-OBSERVE-385. Technique: partition.
    /// Oracle: specification (proc(5), `/proc/loadavg`; the scene of
    /// whyslow §1: load 149 at one runnable task).
    #[test]
    fn the_load_says_its_averages_and_its_excess_over_the_runnable() {
        let load = read_load("149.23 120.01 60.50 2/1830 98765\n").expect("read");
        assert_eq!(
            load,
            Load {
                one: 14_923,
                five: 12_001,
                fifteen: 6_050,
                entities: 1830,
            }
        );
        let scheduler = Scheduler {
            running: 1,
            blocked: 3,
        };
        assert_eq!(load.excess(&scheduler), 14_823);
        let busy = Scheduler {
            running: 200,
            blocked: 0,
        };
        assert_eq!(load.excess(&busy), 0);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: syntax, boundary. Oracle:
    /// specification (what the kernel never writes, refused and said).
    #[test]
    fn a_load_not_of_the_kernel_s_form_is_refused() {
        for (unread, why) in [
            ("0.00 0.01 0.05 1/230\n", "it has 4 words, not five"),
            (
                "0.0 0.01 0.05 1/230 1\n",
                "its average `0.0` is not the kernel's",
            ),
            (
                "0.00 x.01 0.05 1/230 1\n",
                "its average `x.01` is not the kernel's",
            ),
            (
                "0.00 0.01 0.0a 1/230 1\n",
                "its average `0.0a` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 1-230 1\n",
                "its tasks `1-230` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 x/230 1\n",
                "its tasks `x/230` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 1/y 1\n",
                "its tasks `1/y` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 1/230 -1\n",
                "its last ID `-1` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 1/230 +1\n",
                "its last ID `+1` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 +1/230 1\n",
                "its tasks `+1/230` is not the kernel's",
            ),
            (
                "0.00 0.01 0.05 1/+230 1\n",
                "its tasks `1/+230` is not the kernel's",
            ),
            (
                "+0.00 0.01 0.05 1/230 1\n",
                "its average `+0.00` is not the kernel's",
            ),
            (
                "184467440737095516.16 0.01 0.05 1/2 1",
                "its average `184467440737095516.16` is not the kernel's",
            ),
        ] {
            assert_eq!(read_load(unread), Err(why.into()), "{unread:?}");
        }
        assert_eq!(
            read_load("0.00 0.00 0.00 0/1 1").map(|load| load.one),
            Ok(0)
        );
    }

    /// Verifies: REQ-OBSERVE-383, REQ-OBSERVE-385. Technique: partition.
    /// Oracle: specification (proc(5), `/proc/stat`'s `procs_running` and
    /// `procs_blocked`).
    #[test]
    fn the_scheduler_s_counts_are_read_among_the_other_lines() {
        let text = "cpu  10 0 5 900 3 0 0 0 0 0\ncpu0 10 0 5 900 3 0 0 0 0 0\nintr 4 1 2\n\
                    ctxt 99\nbtime 1700000000\nprocesses 4242\nprocs_running 2\nprocs_blocked 231\n";
        assert_eq!(
            read_scheduler(text),
            Ok(Scheduler {
                running: 2,
                blocked: 231,
            })
        );
        assert_eq!(
            read_scheduler("procs_running 2\n"),
            Err("it says no `procs_blocked` as one count".into())
        );
        assert_eq!(
            read_scheduler("procs_running x\nprocs_blocked 1\n"),
            Err("it says no `procs_running` as one count".into())
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification (proc(5), `/proc/vmstat`; mm/vmstat.c's names).
    #[test]
    fn what_reclaim_cost_is_read_from_its_counters() {
        assert_eq!(
            read_reclaim(VMSTAT),
            Ok(Reclaim {
                stalls: 420,
                scanned_waiting: 56_000,
                scanned_in_background: 120_000,
                refaulted_anonymous: 1_200,
                refaulted_file: 88_000,
                swapped_in: 340,
                swapped_out: 9_100,
                compaction_stalls: Some(12),
            })
        );
        let uncompacted = VMSTAT.replace("compact_stall 12\n", "");
        assert_eq!(
            read_reclaim(&uncompacted).map(|reclaim| reclaim.compaction_stalls),
            Ok(None)
        );
        for (unread, why) in [
            ("pswpin 1\n", "it says no `allocstall_` count"),
            ("allocstall_normal x\n", "`allocstall_normal x` is no count"),
            (
                "allocstall_normal +1\n",
                "`allocstall_normal +1` is no count",
            ),
            (
                "allocstall_normal 1\n",
                "it says no `pgscan_direct` as one count",
            ),
        ] {
            assert_eq!(read_reclaim(unread), Err(why.into()), "{unread:?}");
        }
        assert_eq!(
            read_reclaim(&VMSTAT.replace("compact_stall 12", "compact_stall -1")),
            Err("it says no `compact_stall` as one count".into())
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (the machine's files under `proc`; a file
    /// gone; a file not of the form).
    #[test]
    fn the_machine_s_files_are_read_under_its_root_and_refusals_said() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("proc")).expect("made");
        assert!(load(root.path()).is_err_and(|error| error.is_gone()));
        std::fs::write(root.path().join("proc/loadavg"), "1.00 0.50 0.25 1/100 7\n").expect("laid");
        std::fs::write(
            root.path().join("proc/stat"),
            "procs_running 1\nprocs_blocked 0\n",
        )
        .expect("laid");
        std::fs::write(root.path().join("proc/vmstat"), VMSTAT).expect("laid");
        assert_eq!(load(root.path()).map(|load| load.one).ok(), Some(100));
        assert_eq!(
            scheduler(root.path()).map(|counts| counts.running).ok(),
            Some(1)
        );
        assert_eq!(
            reclaim(root.path()).map(|reclaim| reclaim.stalls).ok(),
            Some(420)
        );
        std::fs::write(root.path().join("proc/loadavg"), "1.00\n").expect("laid");
        std::fs::write(root.path().join("proc/stat"), "cpu 1\n").expect("laid");
        std::fs::write(root.path().join("proc/vmstat"), "x 1\n").expect("laid");
        for refused in [
            load(root.path()).map(|_| ()),
            scheduler(root.path()).map(|_| ()),
            reclaim(root.path()).map(|_| ()),
        ] {
            assert!(
                matches!(refused, Err(Error::Malformed { .. })),
                "{refused:?}"
            );
        }
    }

    /// A policy laid under `root`: its current clock and most.
    fn policy(root: &std::path::Path, number: u32, files: [&str; 2]) {
        let at = root.join(format!("sys/devices/system/cpu/cpufreq/policy{number}"));
        std::fs::create_dir_all(&at).expect("made");
        for (file, text) in ["scaling_cur_freq", "cpuinfo_max_freq"]
            .into_iter()
            .zip(files)
        {
            std::fs::write(at.join(file), text).expect("laid");
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (cpufreq.rst: a policy's `scaling_cur_freq`
    /// and `cpuinfo_max_freq` in kHz; a machine without scaling has none).
    #[test]
    fn each_policy_s_clock_is_read_against_the_hardware_s_most_in_its_order() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(frequencies(root.path()).ok(), Some(Vec::new()));
        policy(root.path(), 4, ["800000\n", "4200000\n"]);
        policy(root.path(), 0, ["4100000\n", "4200000\n"]);
        // A governor's own directory beside the policies is no policy.
        std::fs::create_dir_all(root.path().join("sys/devices/system/cpu/cpufreq/schedutil"))
            .expect("made");
        // A policy whose files are gone (its driver unloaded during the
        // reading) is passed over; an inactive one's `EBUSY` is
        // kernel_file's test's.
        std::fs::create_dir_all(root.path().join("sys/devices/system/cpu/cpufreq/policy8"))
            .expect("made");
        assert_eq!(
            frequencies(root.path()).ok(),
            Some(vec![
                Frequency {
                    policy: 0,
                    current: 4_100_000,
                    most: 4_200_000,
                },
                Frequency {
                    policy: 4,
                    current: 800_000,
                    most: 4_200_000,
                },
            ])
        );
        policy(root.path(), 2, ["0800000\n", "1\n"]);
        let malformed = frequencies(root.path()).expect_err("refused");
        assert!(
            matches!(malformed, Error::Malformed { .. }),
            "{malformed:?}"
        );
        let other = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(other.path().join("sys/devices/system/cpu")).expect("made");
        std::fs::write(other.path().join("sys/devices/system/cpu/cpufreq"), "").expect("laid");
        assert!(matches!(frequencies(other.path()), Err(Error::File { .. })));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-383. Technique: property. Oracle:
        /// specification (any load the kernel could write is read as
        /// written).
        #[test]
        fn any_load_the_kernel_could_write_is_read_as_written(
            averages in any::<[u32; 3]>(),
            runnable in any::<u32>(),
            entities in any::<u32>(),
            last in any::<u32>(),
        ) {
            let written = |hundredths: u32| format!("{}.{:02}", hundredths / 100, hundredths % 100);
            let text = format!(
                "{} {} {} {runnable}/{entities} {last}\n",
                written(averages[0]), written(averages[1]), written(averages[2])
            );
            prop_assert_eq!(read_load(&text), Ok(Load {
                one: u64::from(averages[0]),
                five: u64::from(averages[1]),
                fifteen: u64::from(averages[2]),
                entities: u64::from(entities),
            }));
        }
    }
}
