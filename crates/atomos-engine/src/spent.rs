// SPDX-License-Identifier: Apache-2.0

//! What a stage of a build spent, measured where it is spent: by the clock,
//! on a processor -- user and system time of the build's process, and of
//! the programs it ran, reaped or still running under it --, in its
//! threads' waits for a processor, and what the build's control group
//! waited for meanwhile -- the processors, the disks, memory, as the
//! kernel's pressure stall information counts it. Read through the one
//! reader of a process's counts, [`atomos_syscall_process::accounting`],
//! and the one reader of the pressure files,
//! [`atomos_syscall_process::control_group::pressure`].
//!
//! **What it is not: the step clock's credit.** Its figures are said and
//! kept: each stage's, in the build's record and in the sentence a stage
//! that overran is ended with. It ends nothing and lengthens nothing.
//! What a step's clock leaves out of its limit -- the time every program of
//! one sandbox run waited at once, the `full` line of that run's own group,
//! counted while the machine is loaded (the engine's `stalls`, decision
//! 0051's amendment of 2026-12-29) -- is counted there, not here. Here the
//! build's whole group is read, its `some` line: the time at least one of
//! its tasks waited, over a stage, whether a step ran or not.
//!
//! A stage stretched by a full host and a stage that computes too long look
//! the same on the clock: thirty seconds. They are not the same, and a
//! build that overruns says which ([`Went`]); its record keeps every
//! stage's figures, so that a stage grown slower is seen by what it spent
//! (decision 0051, its amendment of 2026-12-27).
//!
//! **Each thread's wait.** The kernel counts a thread's wait for a
//! processor with the thread (`schedstat`), and drops the count when the
//! thread ends. So every thread the engine starts -- through [`accounted`]
//! -- and every thread that compresses the
//! image's blocks ([`crate::store::Remembering`]) is kept past its end
//! ([`Scheduled::kept_past_its_end`]), and the build's wait is theirs and
//! each living thread's ([`Scheduled::process_waited`]). The processor
//! time of every thread is the kernel's own sum, ended threads among it,
//! and whole.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_syscall_process::accounting::{Scheduled, Times};
use atomos_syscall_process::control_group::Group;
use atomos_syscall_process::control_group::pressure::Resource;
use atomos_syscall_process::process::Pid;

/// `work`, for a thread the engine starts: it says its events where the
/// thread that starts it says its own (`atomos_journal::event::inherited`,
/// CONTRIBUTING §5d rule 43), and what it waited for a processor is the
/// build's when it ends ([`Scheduled::kept_past_its_end`]), which the
/// kernel's count of it is not.
pub(crate) fn accounted<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    atomos_journal::event::inherited(move || {
        Scheduled::kept_past_its_end();
        work()
    })
}

/// The processor time the thread `thread` of this process has used, to the
/// nanosecond, read from any of its threads: none where it has ended.
pub(crate) fn processor_of(thread: Pid) -> Option<Duration> {
    atomos_syscall::time::clock_elapsed(atomos_syscall::time::ClockId::ThreadCpuTime(thread)).ok()
}

/// The ID `/proc` lists the thread `thread` by.
fn listed(thread: Pid) -> Option<u32> {
    u32::try_from(thread.as_raw_nonzero().get()).ok()
}

/// What a stage's group waited for, in the order its figures are kept and
/// said: the processors, the disks, memory.
const STALLED: [Resource; 3] = [Resource::Processor, Resource::Disk, Resource::Memory];

/// What the build's process and its group had spent at one moment.
#[derive(Debug, Clone)]
pub(crate) struct Reading {
    at: Instant,
    times: Option<Times>,
    queued: Option<Duration>,
    /// The stage's own thread's counts, for a stage that has one.
    own: Option<Scheduled>,
    /// The processor time of the programs the build ran, reaped or still
    /// running under it.
    programs: Option<Duration>,
    /// The group's stalls, each resource's `some` total, in the order of
    /// [`STALLED`].
    stalls: [Option<Duration>; 3],
}

impl Reading {
    /// Now, in `group` -- the build's own group, where it is known -- and
    /// of the stage's own thread `thread`, for a stage that runs on one.
    pub(crate) fn now(group: Option<&PathBuf>, thread: Option<Pid>) -> Self {
        Self {
            at: Instant::now(),
            times: Times::own(),
            queued: Scheduled::process_waited(),
            own: thread.and_then(listed).and_then(Scheduled::own_thread),
            programs: Times::of_programs(std::process::id()),
            stalls: {
                let group = group.cloned().map(Group::at);
                STALLED.map(|resource| {
                    group
                        .as_ref()
                        .and_then(|group| group.pressure(resource).ok())
                        .and_then(|pressure| pressure.some)
                        .map(|some| some.total)
                })
            },
        }
    }

    /// When it was taken.
    pub(crate) fn at(&self) -> Instant {
        self.at
    }
}

/// What a stage spent, from its beginning to its end or to the moment it
/// was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Spent {
    /// By the clock.
    pub wall: Duration,
    /// On a processor, in user mode: the build's own code.
    pub user: Duration,
    /// On a processor, in system mode: the kernel, working for the build.
    pub system: Duration,
    /// Its threads' waits for a processor, added over them: none where
    /// the kernel keeps no count.
    pub queued: Option<Duration>,
    /// For a stage that runs on a thread of its own, held to that thread's
    /// processor time: that thread's time on a processor, and its wait for
    /// one -- what it is judged by, of which the build's other threads,
    /// another build's in the same process among them, are no part.
    pub own: Option<Scheduled>,
    /// The processor time of the programs the build ran meanwhile -- a
    /// sandbox's, a step's maintainer scripts --, those it reaped and those
    /// still running under it: work the stage had done for it, which its
    /// own threads' time is none of.
    pub programs: Duration,
    /// How long at least one task of the build's control group waited for
    /// the processors, the disks and memory, in that order: none where the
    /// group or its pressure could not be read.
    pub stalled: [Option<Duration>; 3],
}

impl Spent {
    /// What was spent from `before` to `after`.
    pub(crate) fn between(before: &Reading, after: &Reading) -> Self {
        let times = before
            .times
            .zip(after.times)
            .map_or_default(|(before, after)| after.since(&before));
        let mut stalled = [None; 3];
        for (stall, (before, after)) in stalled
            .iter_mut()
            .zip(before.stalls.iter().zip(&after.stalls))
        {
            *stall = before
                .zip(*after)
                .map(|(before, after)| after.saturating_sub(before));
        }
        Self {
            wall: after.at.saturating_duration_since(before.at),
            user: times.user,
            system: times.system,
            queued: before
                .queued
                .zip(after.queued)
                .map(|(before, after)| after.saturating_sub(before)),
            own: before
                .own
                .zip(after.own)
                .map(|(before, after)| after.since(before)),
            programs: before
                .programs
                .zip(after.programs)
                .map_or_default(|(before, after)| after.saturating_sub(before)),
            stalled,
        }
    }

    /// Its processor time, user and system.
    #[must_use]
    pub fn processor(&self) -> Duration {
        self.user.saturating_add(self.system)
    }

    /// The processor time of the work it did: its own, and its programs'.
    #[must_use]
    pub fn computed(&self) -> Duration {
        self.processor().saturating_add(self.programs)
    }

    /// What the build's group waited for the disks.
    #[must_use]
    pub fn disk(&self) -> Option<Duration> {
        self.stalled[1]
    }

    /// Where most of its time went: computing, waiting for a processor, or
    /// waiting for the disks -- or, where none of the three is half of its
    /// time on the clock, on something else: a lock, a child, the network.
    /// A stage on a thread of its own by that thread's counts, each at most
    /// its time on the clock as the group's stall is; any other by the
    /// process's, added over its threads, and the programs it ran.
    #[must_use]
    pub fn went(&self) -> Went {
        let (ran, waited) = self.own.map_or_else(
            || (self.computed(), self.queued.unwrap_or_default()),
            |own| (own.ran, own.waited),
        );
        let candidates = [
            (Went::Computed, ran),
            (Went::WaitedForAProcessor, waited),
            (Went::WaitedForTheDisks, self.disk().unwrap_or_default()),
        ];
        let (went, most) = candidates.into_iter().fold(
            (Went::Elsewhere, Duration::ZERO),
            |(went, most), (which, spent)| {
                if spent > most {
                    (which, spent)
                } else {
                    (went, most)
                }
            },
        );
        if most.saturating_mul(2) < self.wall {
            Went::Elsewhere
        } else {
            went
        }
    }
}

/// Where most of a stage's time went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Went {
    /// It computed: its processor time, its programs' with it, is the most
    /// of it.
    Computed,
    /// It waited for a processor: its threads' waits on a run queue are.
    WaitedForAProcessor,
    /// It waited for the disks: its group's stalls on input and output are.
    WaitedForTheDisks,
    /// None of the three is half of its time on the clock.
    Elsewhere,
}

impl std::fmt::Display for Went {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Computed => "it computed",
            Self::WaitedForAProcessor => "it waited for a processor",
            Self::WaitedForTheDisks => "it waited for the disks",
            Self::Elsewhere => {
                "it neither computed nor waited for a processor or the disks for most of it"
            }
        })
    }
}

/// A length said in seconds, to the hundredth.
fn seconds(length: Duration) -> String {
    format!("{:.2} s", length.as_secs_f64())
}

/// A length that could not be read, said so.
fn counted(length: Option<Duration>) -> String {
    length.map_or_else(|| "(not counted)".to_owned(), seconds)
}

impl std::fmt::Display for Spent {
    /// The one plain sentence: where most of its time went, and the
    /// figures it is judged by.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [processors, disks, memory] = self.stalled.map(counted);
        let (went, wall) = (self.went(), seconds(self.wall));
        write!(formatter, "{went}: of {wall} on the clock, ")?;
        if let Some(own) = self.own {
            let (ran, waited) = (seconds(own.ran), seconds(own.waited));
            let thread = format!(
                "its thread {ran} on a processor and {waited} waiting for one; the build's process "
            );
            formatter.write_str(&thread)?;
        }
        write!(
            formatter,
            "{} on a processor ({} user, {} system) and {} waiting for one, added over its \
             threads; the programs it ran {} on a processor; the build's control group waited {} \
             for the processors, {} for the disks and {} for memory",
            seconds(self.processor()),
            seconds(self.user),
            seconds(self.system),
            counted(self.queued),
            seconds(self.programs),
            processors,
            disks,
            memory
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall_process::accounting::{Scheduled, Times};
    use atomos_testkit::timeout::Timeout;

    use super::{Reading, Spent, Went};

    const fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn spent(wall: u64, user: u64, queued: Option<u64>, disk: Option<u64>) -> Spent {
        Spent {
            wall: ms(wall),
            user: ms(user),
            system: Duration::ZERO,
            queued: queued.map(ms),
            own: None,
            programs: Duration::ZERO,
            stalled: [None, disk.map(ms), None],
        }
    }

    #[test]
    fn a_stage_is_said_by_where_most_of_its_time_went() {
        assert_eq!(
            spent(30_000, 29_000, Some(500), Some(0)).went(),
            Went::Computed
        );
        assert_eq!(
            spent(30_000, 300, Some(29_000), Some(1_000)).went(),
            Went::WaitedForAProcessor
        );
        assert_eq!(
            spent(30_000, 300, Some(1_000), Some(25_000)).went(),
            Went::WaitedForTheDisks
        );
        assert_eq!(
            Went::WaitedForTheDisks.to_string(),
            "it waited for the disks"
        );
        // Asleep on a lock: none of the three is half of it.
        assert_eq!(
            spent(30_000, 100, Some(100), Some(100)).went(),
            Went::Elsewhere
        );
        assert_eq!(spent(30_000, 100, None, None).went(), Went::Elsewhere);
        // Many threads compute more than the clock: computed.
        assert_eq!(
            spent(1_000, 40_000, Some(2_000), None).went(),
            Went::Computed
        );
        // The build's threads idle while a program it ran -- a sandbox's,
        // a maintainer script -- computes: computed, never "neither".
        let programs = Spent {
            programs: ms(25_000),
            ..spent(30_000, 100, Some(100), Some(100))
        };
        assert_eq!(programs.went(), Went::Computed);
        assert_eq!(programs.computed(), ms(25_100));
    }

    #[test]
    fn the_sentence_says_where_it_went_and_every_figure() {
        let said = Spent {
            wall: ms(30_000),
            user: ms(380),
            system: ms(20),
            queued: Some(ms(28_700)),
            own: None,
            programs: Duration::ZERO,
            stalled: [Some(ms(18_250)), Some(ms(310)), None],
        }
        .to_string();
        assert_eq!(
            said,
            "it waited for a processor: of 30.00 s on the clock, 0.40 s on a processor (0.38 s \
             user, 0.02 s system) and 28.70 s waiting for one, added over its threads; the \
             programs it ran 0.00 s on a processor; the build's control group waited 18.25 s for \
             the processors, 0.31 s for the disks and (not counted) for memory"
        );
        // A stage on a thread of its own: judged by that thread, beside a
        // process whose other threads computed the more.
        let own = Spent {
            wall: ms(30_000),
            user: ms(90_000),
            system: ms(1_000),
            queued: Some(ms(40_000)),
            own: Some(Scheduled {
                ran: ms(300),
                waited: ms(27_500),
                turns: 900,
            }),
            programs: Duration::ZERO,
            stalled: [Some(ms(18_250)), Some(ms(310)), Some(ms(0))],
        };
        assert_eq!(own.went(), Went::WaitedForAProcessor);
        assert_eq!(
            own.to_string(),
            "it waited for a processor: of 30.00 s on the clock, its thread 0.30 s on a \
             processor and 27.50 s waiting for one; the build's process 91.00 s on a processor \
             (90.00 s user, 1.00 s system) and 40.00 s waiting for one, added over its threads; \
             the programs it ran 0.00 s on a processor; the build's control group waited 18.25 s \
             for the processors, 0.31 s for the disks and 0.00 s for memory"
        );
        // A stage whose programs computed while the build's threads waited
        // on them says so, and their figure.
        let sandboxed = Spent {
            wall: ms(30_000),
            user: ms(40),
            system: ms(60),
            queued: Some(ms(10)),
            own: None,
            programs: ms(27_000),
            stalled: [Some(ms(500)), Some(ms(0)), Some(ms(0))],
        };
        assert_eq!(
            sandboxed.to_string(),
            "it computed: of 30.00 s on the clock, 0.10 s on a processor (0.04 s user, 0.06 s \
             system) and 0.01 s waiting for one, added over its threads; the programs it ran \
             27.00 s on a processor; the build's control group waited 0.50 s for the \
             processors, 0.00 s for the disks and 0.00 s for memory"
        );
        assert!(
            Spent {
                wall: ms(10),
                ..Spent::default()
            }
            .to_string()
            .starts_with(
                "it neither computed nor waited for a processor or the disks for most of it: "
            )
        );
    }

    #[test]
    fn what_was_spent_is_the_difference_of_two_readings() {
        let at = Instant::now();
        let times = |user: u64, system: u64| Times {
            user: ms(user),
            system: ms(system),
            children_user: Duration::ZERO,
            children_system: Duration::ZERO,
        };
        let before = Reading {
            at,
            times: Some(times(1_000, 200)),
            queued: Some(ms(50)),
            own: Some(Scheduled {
                ran: ms(100),
                waited: ms(10),
                turns: 3,
            }),
            programs: Some(ms(700)),
            stalls: [Some(ms(10)), Some(ms(20)), None],
        };
        let after = Reading {
            at: at + ms(3_000),
            times: Some(times(1_500, 260)),
            queued: Some(ms(2_050)),
            own: Some(Scheduled {
                ran: ms(160),
                waited: ms(1_810),
                turns: 9,
            }),
            programs: Some(ms(2_900)),
            stalls: [Some(ms(1_010)), Some(ms(20)), Some(ms(5))],
        };
        assert_eq!(
            Spent::between(&before, &after),
            Spent {
                wall: ms(3_000),
                user: ms(500),
                system: ms(60),
                queued: Some(ms(2_000)),
                own: Some(Scheduled {
                    ran: ms(60),
                    waited: ms(1_800),
                    turns: 6,
                }),
                programs: ms(2_200),
                stalled: [Some(ms(1_000)), Some(Duration::ZERO), None],
            }
        );
        assert_eq!(after.at(), at + ms(3_000));
        // A reading the kernel said nothing in counts nothing.
        let unread = Reading {
            times: None,
            queued: None,
            programs: None,
            ..before.clone()
        };
        let spent = Spent::between(&unread, &after);
        assert_eq!(
            (spent.processor(), spent.queued, spent.programs),
            (Duration::ZERO, None, Duration::ZERO)
        );
    }

    #[test]
    fn a_reading_of_this_process_counts_its_work() {
        // Technique: this thread computes 50 ms of its own processor time,
        // as its own clock counts it, between two readings of the process,
        // whose other threads run other tests meanwhile. Oracle: the
        // process spent at least that, less the two ticks /proc rounds
        // down by.
        let thread = atomos_syscall::thread::gettid().expect("its ID");
        let own = || super::processor_of(thread).expect("its processor time");
        let before = Reading::now(None, Some(thread));
        let from = own();
        let started = Instant::now();
        let mut spun = 0_u64;
        while own().saturating_sub(from) < ms(50) {
            spun = spun.wrapping_add(std::hint::black_box(1));
            assert!(
                started.elapsed() < Timeout::Answer.duration(),
                "half a minute and not 50 ms on a processor"
            );
        }
        let spent = Spent::between(&before, &Reading::now(None, Some(thread)));
        assert!(spent.processor() >= ms(30), "{spent:?}");
        // Its own thread's count, brought up to its last tick or switch.
        assert!(spent.own.is_some_and(|own| own.ran >= ms(40)), "{spent:?}");
        assert!(spent.wall >= ms(50), "{spent:?}");
        assert_eq!(spent.stalled, [None, None, None], "no group named");
        assert!(spent.queued.is_some());
        assert!(spun > 0);
    }

    #[test]
    fn a_reading_counts_the_programs_the_process_ran_running_and_reaped() {
        // Technique: this process starts a program that computes, reads
        // while it runs, and again once it is reaped. Oracle: the
        // program's own count in its /proc/<pid>/stat -- what it had spent
        // as the first reading was taken -- is in the programs' figure
        // both times: running, by its own fields; reaped, by this
        // process's children's.
        let before = Reading::now(None, None);
        let mut program = atomos_testkit::run::command("sh")
            .args(["-c", "while :; do :; done"])
            .spawn()
            .expect("started");
        let proc = std::path::Path::new("/proc");
        let spent_by_it = || {
            atomos_syscall_process::proc_pid::process_stat(proc, program.id())
                .ok()
                .and_then(|stat| Times::said(&stat))
                .map_or_default(|times| times.processor())
        };
        let started = Instant::now();
        while spent_by_it() < ms(50) {
            assert!(
                started.elapsed() < Timeout::Answer.duration(),
                "half a minute and the program not 50 ms on a processor"
            );
            std::thread::yield_now();
        }
        let running = Spent::between(&before, &Reading::now(None, None));
        assert!(running.programs >= ms(50), "{running:?}");
        program.kill().expect("killed");
        // Killed, its wait ends at once.
        program.wait().expect("reaped");
        let reaped = Spent::between(&before, &Reading::now(None, None));
        assert!(reaped.programs >= ms(50), "{reaped:?}");
    }
}
