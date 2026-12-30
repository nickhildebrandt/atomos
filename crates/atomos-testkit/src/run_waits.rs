// SPDX-License-Identifier: Apache-2.0

//! What a run's [`Bound`](crate::run::Bound) takes away from the clock: the waits of
//! its program's threads for a processor, or the time its control groups
//! were throttled where a look finds that more.
//!
//! **A group held to a quota.** A control group whose quota of the processor
//! (`cpu.max`) is spent is throttled to the end of its period: its threads
//! wait for a processor though one is free. The kernel counts that wait in
//! each thread's `schedstat` too, when it ends (Linux 6.12, measured), but a
//! wait in a throttled group lasts whole periods, and a thread that ends as
//! soon as it is given a processor takes all of its last wait with it before
//! a look can see it: under the flakes stage's starved row, a quota of a
//! hundredth of a processor, a program whose band of threads had waited 2 s
//! for a processor by its own count was counted 1.30 s and overran by the
//! rest (2026-12-28). So a [`Bound`](crate::run::Bound) reads at each look the time each control
//! group of its program was throttled -- its own and each above it, as
//! `/proc/<pid>/cgroup` names them, `cpu.stat`'s `throttled_usec`, which the
//! kernel adds over the processors -- and counts the most one group grew
//! since the last look, no more than the clock between the two looks: a
//! group keeps its count when a thread ends, and a group's count overlaps
//! those of the groups above it.
//!
//! **The larger, never both.** A living thread's throttled wait is in its
//! `schedstat` and in its group's count alike: two counts of one wait. So
//! each look takes away the larger of the two -- what the threads' waits
//! grew since the last look, added, and what the group grew -- never their
//! sum, which held a program of one thread, always runnable in a group of
//! half a processor, to the clock less half of it twice: none of its own
//! time, stopped by the clock's ceiling alone (the review of 2026-12-29).
//! Held to the larger, such a program given 2 s overran at 3.94 s by the
//! clock, 2.02 s of it on a processor (the tests below, on a build VM). The
//! larger is the stricter side: where in one look a thread that ended took
//! its throttled wait with it and another waited for a busy processor, only
//! the larger is taken away, and the own time is more than the truth by the
//! smaller -- an overrun sooner, never later.
//!
//! The limits, plainly. A throttled wait that a look sees in its group's
//! count before the thread's wait has ended is taken away again when it
//! ends, where the next look's group grew less: a wait longer than the span
//! between two looks -- as a quota's period longer than
//! [`SAMPLING_PERIOD`](crate::run::SAMPLING_PERIOD) makes one; `cpu.max`'s
//! default period is as long -- is so taken away up to twice; so is a wait
//! still under way at the verdict, inferred beside the looks' counts. Both
//! only make the wait for a program longer, never past the clock's ceiling.
//! And a group's count holds what its other processes were throttled too: a
//! program asleep in a group that they keep throttled grows its own time no
//! faster than the group runs -- held to half a processor, it overruns at
//! twice its bound; in the starved row, a hundredth, it is bounded by the
//! clock's ceiling alone, as one whose threads wait runnable is. A group the
//! program enters after the bound was set is counted from the first look
//! that sees it, and one that has no quota counts nothing; where the kernel
//! keeps no such count -- no processor controller on the group -- the
//! threads' waits alone count.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What the kernel counted of a program at a look.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Look {
    /// Each of its threads' counts, by its ID.
    pub(crate) threads: BTreeMap<u32, Counts>,
    /// Each of its control groups' throttled time, by its directory.
    pub(crate) groups: BTreeMap<PathBuf, Duration>,
}

impl Look {
    /// The process `pid`'s, read now: nothing where it is not there.
    pub(crate) fn of(pid: u32) -> Self {
        Self {
            threads: counts_of(pid),
            groups: throttled_of(pid),
        }
    }
}

/// What a program's threads waited for a processor, as its [`Bound`](crate::run::Bound)
/// counted it up to its last look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    /// Each of its threads, by its ID, as it was seen then.
    pub(crate) seen: BTreeMap<u32, Seen>,
    /// What its threads waited since the bound was set, added.
    pub(crate) queued: Duration,
    /// How many threads were counted.
    pub(crate) threads: usize,
}

/// A thread as a look saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seen {
    /// What the kernel counted of it then.
    pub(crate) counts: Counts,
    /// When, from the bound's start, a look last saw it moved -- given a
    /// processor, or longer on one, since the look before -- or first saw
    /// it.
    pub(crate) moved: Duration,
}

impl Account {
    /// The account of a program whose threads the kernel counted as
    /// `counts` at the bound's start: nothing waited yet.
    pub(crate) fn of(counts: BTreeMap<u32, Counts>) -> Self {
        Self {
            threads: counts.len(),
            seen: counts
                .into_iter()
                .map(|(thread, counts)| {
                    let moved = Duration::ZERO;
                    (thread, Seen { counts, moved })
                })
                .collect(),
            queued: Duration::ZERO,
        }
    }

    /// The account taken on to a look at `at` from the bound's start, at
    /// which the kernel counted the program's threads as `counts`: what
    /// each waited since the last look, added (`crate::run`'s words, "Every
    /// thread's wait"). A thread
    /// not in the last look began since, and all its count is new; so is a
    /// thread whose counts went back, which the kernel never says of one
    /// thread: its ID is another's, given again after the first ended -- an
    /// ID the kernel gives again only once it has given every other of its
    /// range, so that one given again within a look and counted no lower is
    /// not told apart. A thread of the last look that is not in this one
    /// has ended, its count gone with it. What they waited since the last
    /// look, added, is given back.
    pub(crate) fn looked(&mut self, at: Duration, counts: BTreeMap<u32, Counts>) -> Duration {
        let (mut grown, mut begun) = (Duration::ZERO, 0);
        let seen = counts
            .into_iter()
            .map(|(thread, counts)| {
                let seen = match self.seen.get(&thread) {
                    Some(before) if counts.follows(before.counts) => {
                        grown = grown
                            .saturating_add(counts.waited.saturating_sub(before.counts.waited));
                        let moved = if counts.moved_from(before.counts) {
                            at
                        } else {
                            before.moved
                        };
                        Seen { counts, moved }
                    }
                    _ => {
                        begun += 1;
                        grown = grown.saturating_add(counts.waited);
                        Seen { counts, moved: at }
                    }
                };
                (thread, seen)
            })
            .collect();
        self.queued = self.queued.saturating_add(grown);
        self.threads = self.threads.saturating_add(begun);
        self.seen = seen;
        grown
    }

    /// What a wait the kernel has not added yet may hold at `at`, the moment
    /// of the last look: of the threads `runnable` says are runnable but no
    /// look since `moved` saw moved, the longest span since. Deliberately
    /// the stricter side: the longest, not the spans added as
    /// [`Account::looked`] adds the waits that ended -- the spans are
    /// inferred, not counted, and each may have been sleep before the
    /// thread woke -- so a program whose threads are all stuck at once is
    /// held to its own time less the longest of them, never less. A kernel
    /// that keeps no account gives no thread a turn: then nothing is
    /// inferred, and the clock alone counts.
    pub(crate) fn waiting(&self, at: Duration, runnable: impl Fn(u32) -> bool) -> Duration {
        if !self.seen.values().any(|seen| seen.counts.turns > 0) {
            return Duration::ZERO;
        }
        self.seen
            .iter()
            .filter(|(_, seen)| seen.moved < at)
            .filter(|&(&thread, _)| runnable(thread))
            .map(|(_, seen)| at.saturating_sub(seen.moved))
            .max()
            .unwrap_or_default()
    }
}

/// What a program's control groups were throttled, as its [`Bound`](crate::run::Bound)
/// counted it up to its last look (the module's words, "A group held to a
/// quota").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Throttling {
    /// Each group's throttled time, by its directory, as it was read then.
    pub(crate) seen: BTreeMap<PathBuf, Duration>,
    /// What they were throttled since the bound was set beyond what its
    /// threads were counted waiting: at each look, what the most of one
    /// group grew less what the threads' waits grew, where it was more,
    /// added (the module's words, "The larger, never both").
    pub(crate) throttled: Duration,
}

impl Throttling {
    /// The throttling of a program whose groups the kernel counted as
    /// `groups` at the bound's start: nothing throttled yet.
    pub(crate) fn of(groups: BTreeMap<PathBuf, Duration>) -> Self {
        Self {
            seen: groups,
            throttled: Duration::ZERO,
        }
    }

    /// The throttling taken on to a look `span` after the last, at which
    /// the kernel counted the program's groups as `groups` and its threads'
    /// waits had grown by `waited`: the most any one group was throttled
    /// since the last look, never more than `span`, where it is more than
    /// `waited` -- by so much; nothing where it is not (the module's words,
    /// "The larger, never both"). A group nests in the groups above it, and
    /// each counts a period throttled once for every processor it was
    /// throttled on, so that the counts overlap: the program waited no
    /// longer than the clock between two looks, however many groups say it.
    /// A group not in the last look -- one the program entered since, or one
    /// whose count could not be read then -- is counted from this look on,
    /// and so is one whose count went back, which the kernel never says of
    /// one group: it was made again under the same name.
    pub(crate) fn looked(
        &mut self,
        span: Duration,
        groups: BTreeMap<PathBuf, Duration>,
        waited: Duration,
    ) {
        let grown = groups
            .iter()
            .filter_map(|(group, &now)| now.checked_sub(*self.seen.get(group)?))
            .max()
            .unwrap_or_default()
            .min(span);
        self.throttled = self.throttled.saturating_add(grown.saturating_sub(waited));
        self.seen = groups;
    }
}

/// Where the unified hierarchy of control groups is mounted.
pub(crate) const HIERARCHY: &str = "/sys/fs/cgroup";

/// How long each control group of the process `pid` -- its own and each
/// above it -- was throttled, by its directory, as their `cpu.stat` say:
/// none where the process is not there.
pub(crate) fn throttled_of(pid: u32) -> BTreeMap<PathBuf, Duration> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).map_or_else(
        |_| BTreeMap::new(),
        |listed| throttled_in(Path::new(HIERARCHY), &listed),
    )
}

/// How long each group a process's `cgroup` file, `listed`, names in the
/// unified hierarchy mounted at `hierarchy` (`0::/path`) -- that group and
/// each above it, the hierarchy's root not among them -- was throttled, as
/// its `cpu.stat` says. A group whose count cannot be read, or that keeps
/// none (no processor controller), is not among them; neither is any where
/// the path climbs out of the hierarchy (`..`, a group outside the
/// process's control group namespace).
pub(crate) fn throttled_in(hierarchy: &Path, listed: &str) -> BTreeMap<PathBuf, Duration> {
    let Some(own) = listed.lines().find_map(|line| line.strip_prefix("0::")) else {
        return BTreeMap::new();
    };
    let own = Path::new(own);
    if !own.components().all(|part| {
        matches!(
            part,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )
    }) {
        return BTreeMap::new();
    }
    own.ancestors()
        .filter(|group| group.parent().is_some())
        .filter_map(|group| {
            let directory = hierarchy.join(group.strip_prefix("/").ok()?);
            let stat = std::fs::read_to_string(directory.join("cpu.stat")).ok()?;
            Some((directory, throttled(&stat)?))
        })
        .collect()
}

/// How long a group was throttled, as its `cpu.stat`, `stat`, says it
/// (`throttled_usec`, in microseconds): none where it says none.
pub(crate) fn throttled(stat: &str) -> Option<Duration> {
    stat.lines()
        .find_map(|line| line.strip_prefix("throttled_usec "))?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_micros)
}

/// What the kernel counts of a thread's scheduling (its `schedstat`, as
/// the kernel's `sched-stats.rst` names its three fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Counts {
    /// Its time on a processor.
    pub(crate) ran: Duration,
    /// Its time waiting on a run queue, each wait added when it ends.
    pub(crate) waited: Duration,
    /// How many times it was given a processor.
    pub(crate) turns: u64,
}

impl Counts {
    /// What a `schedstat` line says, in nanoseconds but the turns: none
    /// where it says not all three.
    pub(crate) fn said(schedstat: &str) -> Option<Self> {
        let mut fields = schedstat.split_whitespace();
        let mut next = || fields.next()?.parse::<u64>().ok();
        Some(Self {
            ran: Duration::from_nanos(next()?),
            waited: Duration::from_nanos(next()?),
            turns: next()?,
        })
    }

    /// Whether these are a later look at the thread `before` was of: no
    /// count lower.
    pub(crate) fn follows(self, before: Self) -> bool {
        self.ran >= before.ran && self.waited >= before.waited && self.turns >= before.turns
    }

    /// Whether the thread was given a processor, or ran on longer, since
    /// `before`.
    pub(crate) fn moved_from(self, before: Self) -> bool {
        self.ran != before.ran || self.turns != before.turns
    }
}

/// The field of `/proc/<pid>/stat` that names the state.
const STATE: usize = 3;

/// Whether the thread `thread` of the process `pid` is runnable -- on a
/// processor, or waiting for one: `R`, the state its `stat` says -- and
/// not where it is not there.
pub(crate) fn runnable(pid: u32, thread: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/task/{thread}/stat"))
        .is_ok_and(|stat| crate::run::stat_word(&stat, STATE) == Some("R"))
}

/// What the kernel counts of each thread of the process `pid`, by its ID,
/// as its `schedstat` says (`/proc/<pid>/task/<tid>/schedstat`): none
/// where the process is not there. A thread that ended between the listing
/// and its reading, or whose counts say nothing readable, is not among
/// them.
pub(crate) fn counts_of(pid: u32) -> BTreeMap<u32, Counts> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return BTreeMap::new();
    };
    threads
        .filter_map(Result::ok)
        .filter_map(|thread| {
            let id = thread.file_name().to_str()?.parse().ok()?;
            let schedstat = std::fs::read_to_string(thread.path().join("schedstat")).ok()?;
            Some((id, Counts::said(&schedstat)?))
        })
        .collect()
}

/// The run queue's wait a `schedstat` line says -- its second field, in
/// nanoseconds, after the time on a processor and before the turns: none
/// where it says not all three.
pub(crate) fn waited_for_a_processor(schedstat: &str) -> Option<Duration> {
    Counts::said(schedstat).map(|counts| counts.waited)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::BufRead as _;
    use std::os::fd::AsFd as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Stdio};
    use std::time::Duration;

    use super::{HIERARCHY, Throttling, counts_of, throttled, throttled_in, throttled_of};
    use crate::run::{SAMPLING_PERIOD, ceiling, ended_within, watched};
    use crate::timeout::Timeout;

    #[test]
    fn a_program_s_throttled_time_is_read_from_the_cpu_stat_of_its_group_and_each_above() {
        // A stand-in of the unified hierarchy: the program's group three
        // deep, the middle one with no processor controller -- a `cpu.stat`
        // without `throttled_usec` -- and the root's count never read.
        let hierarchy = tempfile::tempdir().expect("a directory of the test's own");
        let root = hierarchy.path();
        let stat = |throttled: &str| {
            format!(
                "usage_usec 41821\nuser_usec 41821\nsystem_usec 0\nnr_periods 40\n\
                 nr_throttled 40\n{throttled}nr_bursts 0\nburst_usec 0\n"
            )
        };
        // Each count as its file says it, in microseconds: the program's
        // own group's, and the one above the middle one.
        let (own, above): (u64, u64) = (3_547_683, 2500);
        for (group, throttled) in [
            ("", "throttled_usec 99\n".to_owned()),
            ("a", format!("throttled_usec {above}\n")),
            ("a/b", String::new()),
            ("a/b/c", format!("throttled_usec {own}\n")),
        ] {
            std::fs::create_dir_all(root.join(group)).expect("a group");
            std::fs::write(root.join(group).join("cpu.stat"), stat(&throttled))
                .expect("its cpu.stat");
        }
        assert_eq!(
            throttled_in(root, "0::/a/b/c\n"),
            BTreeMap::from([
                (root.join("a"), Duration::from_micros(above)),
                (root.join("a/b/c"), Duration::from_micros(own)),
            ])
        );
        // A group not there, the root alone, a path out of the hierarchy, and
        // a list with no line of the unified hierarchy: nothing.
        for listed in [
            "0::/gone\n",
            "0::/\n",
            "0::/../a\n",
            "0::/a/../a/b/c\n",
            "1:name=systemd:/a\n",
            "",
        ] {
            assert_eq!(throttled_in(root, listed), BTreeMap::new(), "{listed:?}");
        }
        assert_eq!(throttled(&stat("throttled_usec many\n")), None);
        // A process that is not there is in no group; this test's own is
        // read where the kernel keeps its count.
        assert_eq!(throttled_of(u32::MAX), BTreeMap::new());
        assert!(
            throttled_of(std::process::id())
                .keys()
                .all(|group| group.starts_with(HIERARCHY) && group != Path::new(HIERARCHY)),
            "{:?}",
            throttled_of(std::process::id())
        );
    }

    #[test]
    fn what_one_group_was_throttled_at_the_most_since_the_last_look_is_added_once() {
        // The clock between two looks: a sampling period, as a bound's
        // looks are due; each count in hundredths of it.
        let span = SAMPLING_PERIOD;
        let part = |hundredths: u32| span * hundredths / 100;
        let groups = |counts: &[(&str, u32)]| -> BTreeMap<PathBuf, Duration> {
            counts
                .iter()
                .map(|&(group, count)| (PathBuf::from(group), part(count)))
                .collect()
        };
        let mut throttling = Throttling::of(groups(&[("/a", 10), ("/a/b", 4)]));
        assert_eq!(throttling.throttled, Duration::ZERO);
        // Both throttled since, the group and the one it nests in: the
        // most of one taken, once.
        throttling.looked(span, groups(&[("/a", 15), ("/a/b", 34)]), Duration::ZERO);
        assert_eq!(throttling.throttled, part(30));
        // A group entered since is counted from this look on; one left is
        // forgotten; one whose count went back -- made again -- too.
        throttling.looked(span, groups(&[("/a", 1), ("/c", 90)]), Duration::ZERO);
        assert_eq!(throttling.throttled, part(30));
        throttling.looked(span, groups(&[("/a", 2), ("/c", 100)]), Duration::ZERO);
        assert_eq!(throttling.throttled, part(40));
        // Throttled on many processors at once -- longer than the clock
        // between the looks: no more than it.
        throttling.looked(span, groups(&[("/a", 2), ("/c", 260)]), Duration::ZERO);
        assert_eq!(throttling.throttled, part(40) + span);
        // Nothing throttled, or no group read: nothing added.
        throttling.looked(span, groups(&[("/a", 2), ("/c", 260)]), Duration::ZERO);
        throttling.looked(span, BTreeMap::new(), Duration::ZERO);
        assert_eq!(throttling.throttled, part(40) + span);
        assert_eq!(throttling.seen, BTreeMap::new());
    }

    #[test]
    fn a_look_takes_away_the_larger_of_the_threads_waits_and_the_groups_throttling_never_both() {
        let ms = Duration::from_millis;
        let group = |count| BTreeMap::from([(PathBuf::from("/a"), ms(count))]);
        let mut throttling = Throttling::of(group(0));
        // One thread, always runnable in a group of half a processor: its
        // throttled half of the look is in its own wait and in its group's
        // count alike -- taken away once, as its wait.
        throttling.looked(ms(100), group(50), ms(50));
        assert_eq!(throttling.throttled, Duration::ZERO);
        // The threads' waits the larger -- another thread waited for a busy
        // processor too: they alone.
        throttling.looked(ms(100), group(100), ms(80));
        assert_eq!(throttling.throttled, Duration::ZERO);
        // The group's the larger -- a thread that ended took its wait with
        // it: what the group grew beyond the waits.
        throttling.looked(ms(100), group(190), ms(30));
        assert_eq!(throttling.throttled, ms(60));
        // Throttled on many processors at once: no more than the clock
        // between the looks, less the waits.
        throttling.looked(ms(100), group(490), ms(40));
        assert_eq!(throttling.throttled, ms(120));
    }

    /// The quota of the scope the tests of a group held to a quota run
    /// their program in, as the user's service manager takes it: half a
    /// processor.
    const HALF: &str = "CPUQuota=50%";

    /// The bound of its own time a program held to [`HALF`] is given: its
    /// clock passes it at twice it, and its [`ceiling`] at ten times. Twenty
    /// sampling periods, a bound's looks: long beside one, so that a look's
    /// slack -- the time on a processor the second test allows past the
    /// bound -- is a twentieth of it; and short, so that each test ends at
    /// some four seconds by the clock.
    const BOUND: Duration = SAMPLING_PERIOD.saturating_mul(20);

    /// `script`, run by `/bin/sh` in a scope of its own held to [`HALF`]
    /// (`systemd-run --user --scope`, in the test's own slice), once it
    /// said its first line there, `placed` -- read within [`Timeout::Start`],
    /// the program killed past it -- and its scope's `cpu.max` says the
    /// quota: the program is in the group, and the group is held.
    fn held_to_half(script: &str) -> Child {
        let mut child = crate::run::command("systemd-run")
            .args([
                "--user",
                "--scope",
                "--slice-inherit",
                "--quiet",
                "-p",
                HALF,
            ])
            .args(["--", "/bin/sh", "-c", script])
            .stdout(Stdio::piped())
            .spawn()
            .expect("systemd-run runs");
        let pid = atomos_syscall_process::process::Pid::from_child(child.id()).expect("its ID");
        let process =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("its pidfd");
        let output = child.stdout.take().expect("its output");
        let mut said = String::new();
        let read = watched(process.as_fd(), Timeout::Start, || {
            std::io::BufReader::new(output).read_line(&mut said)
        });
        assert!(matches!(read, Ok(Ok(_))), "{read:?}");
        assert_eq!(said, "placed\n", "the program not started in its scope");
        let listed =
            std::fs::read_to_string(format!("/proc/{}/cgroup", child.id())).expect("its group");
        let group = listed
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .expect("in the unified hierarchy");
        let quota = std::fs::read_to_string(Path::new(HIERARCHY).join(group).join("cpu.max"));
        assert_eq!(quota.ok().as_deref(), Some("50000 100000\n"), "{group}");
        child
    }

    /// Verifies: CONTRIBUTING.md §5d rule 35, a program's own time in a
    /// group held to a quota. Technique: scenario. Oracle: the kernel's
    /// `cpu.max`, set by the user's service manager.
    ///
    /// A program asleep in a group held to half a processor, which a busy
    /// process of the group keeps throttled: its own time grows as the
    /// group runs, half as fast as the clock (`crate::run_waits`, "The
    /// limits, plainly"), and it overruns its bound at about twice it by
    /// the clock -- by its own time, well before its ceiling.
    #[test]
    #[ignore = "an oracle: needs systemd-run, and the mechanism stage runs it"]
    fn a_program_asleep_in_a_group_held_to_half_a_processor_overruns_its_bound_before_its_ceiling()
    {
        let mut child = held_to_half("while :; do :; done & echo placed; exec sleep 600");
        let ended = ended_within(&child, BOUND).expect("waited for");
        child.wait().expect("reaped");
        let Some(overrun) = ended.err() else {
            panic!("ended within its bound, though asleep past it");
        };
        println!("{overrun}");
        assert!(overrun.own() >= BOUND, "{overrun}");
        assert!(
            overrun.wall < ceiling(BOUND),
            "stopped by its ceiling: {overrun}"
        );
        assert!(
            overrun.throttled > Duration::ZERO,
            "its group not throttled: {overrun}"
        );
    }

    /// Verifies: CONTRIBUTING.md §5d rule 35, a program's own time in a
    /// group held to a quota. Technique: scenario, with a breaker: the
    /// threads' waits and the group's throttled time added, two counts of
    /// one wait, leave it none of its own time, and only its ceiling stops
    /// it. Oracle: the kernel's `cpu.max`, set by the user's service
    /// manager, and the kernel's count of its time on a processor.
    ///
    /// A program of one thread, always runnable in a group held to half a
    /// processor: it runs half the clock, and is caught as over its time
    /// once that half has passed its bound -- at about twice the bound by
    /// the clock, not at its ceiling -- its time on a processor then past
    /// the bound within a look.
    #[test]
    #[ignore = "an oracle: needs systemd-run, and the mechanism stage runs it"]
    fn a_program_always_runnable_in_a_group_held_to_half_a_processor_is_caught_past_its_bound() {
        let mut child = held_to_half("echo placed; while :; do :; done");
        let ended = ended_within(&child, BOUND).expect("waited for");
        let ran: Vec<Duration> = counts_of(child.id())
            .values()
            .map(|counts| counts.ran)
            .collect();
        child.wait().expect("reaped");
        let Some(overrun) = ended.err() else {
            panic!("ended within its bound, though always runnable past it");
        };
        println!("{overrun}; {ran:?} on a processor");
        assert!(overrun.own() >= BOUND, "{overrun}");
        assert!(
            overrun.wall < ceiling(BOUND),
            "stopped by its ceiling: {overrun}"
        );
        assert!(
            ran.iter().all(|&ran| ran + SAMPLING_PERIOD >= BOUND) && ran.len() == 1,
            "{ran:?} on a processor: {overrun}"
        );
    }
}
