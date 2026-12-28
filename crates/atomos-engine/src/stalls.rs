// SPDX-License-Identifier: Apache-2.0

//! What the build sandbox's programs waited for the machine -- for a
//! processor and for the disk -- as the kernel accounts it to a control
//! group of each run's own (decision 0051, amended 2026-12-29): beside its
//! waits for the build's files, what a stage's clock leaves out
//! ([`crate::watchdog`]), so that a loaded machine draws a stage out and
//! does not end it, and a hang still ends it.
//!
//! **What is counted** is each group's pressure stall information, its
//! `full` line (the kernel's `Documentation/accounting/psi.rst`): the time
//! in which every program of the run that was not idle waited -- for a
//! processor while one of them could run and none of them did
//! (`cpu.pressure`), for the disk while one of them waited for its input or
//! output and none ran (`io.pressure`). On each processor the two exclude
//! each other (the kernel's `test_state`: a task running, or none), and the
//! kernel's account of a group is their share of each processor's time the
//! group was busy on, so the two together never count a second twice nor
//! more seconds than passed. Time asleep -- on input, a lock, a socket, a
//! timer -- is no stall: an idle task is in neither. Time a program spends
//! on a processor is in neither either: a program that spins under load is
//! ended by its own processor time, never by the load. `some`, the time at
//! least one waited, is not counted: two programs of a run on one loaded
//! processor keep it at every second while they spin (measurement 0530).
//!
//! **A disk wait is counted only while the programs' bytes still move**:
//! between two looks, the wait for the disk is credited where the bytes the
//! programs' processes read from and wrote to storage grew
//! ([`atomos_syscall_process::proc_pid::Storage`], a reaped child's added to
//! its reaper's), and where the run ended -- its programs' input and output
//! were done. A wait across which no byte moved is not credited: kept as
//! unanswered, so that a stage that a stopped disk holds is ended and its
//! report says that it was the disk. The watchdog looks every second, so a
//! disk that stops after it moved some of the bytes is credited the span
//! of the look in which it stopped, a second at the most, and the stage
//! ends within that of its limit. Such a wait is lost
//! for good, also where the disk answers later -- a long `fsync` across a
//! look --: the stage is credited less than it waited, never more. A
//! process that has ended and is not yet reaped is no longer in the
//! group's list and its bytes are not yet its reaper's, so the total can
//! dip between two looks: only bytes past the most ever seen count as
//! moved.
//!
//! **Nor is a wait for memory credited as one for the disk:** a task that
//! reads back a page the kernel took from it while memory is short waits
//! for the disk and for memory at once, and its bytes move; a run that
//! thrashes against its memory would be credited as on a slow disk. Of the
//! disk's `full` time, what `memory.pressure`'s `full` counted in the same
//! span is left out.
//!
//! **Where it is counted:** only in a group that holds a run's programs and
//! nothing else, made beneath the build's own group where the service
//! manager delegated that group to the build ([`crate::accounting`]); the
//! machine's own pressure, `/proc/pressure`, counts every other program's
//! waits as well -- its processor's `full` is nought by definition and its
//! `some` near every second on a loaded machine -- and would credit a
//! sleeping stage the load around it. Elsewhere nothing is counted, and the
//! stage's clock is the wall's, as before the amendment.
//!
//! **Several runs at once** are looked at together: each look credits the
//! one whose waits came to the most since the look before, never the sum,
//! so that two runs' waits in the same second are one second.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::control_group::Group;
use atomos_syscall_process::control_group::pressure::Resource;

/// What the build sandbox's programs waited for the machine, counted from
/// the build's start; each only ever grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stalled {
    /// For a processor: the time none of a run's programs ran and one
    /// could.
    pub processor: Duration,
    /// For the disk, while their bytes moved: the time none of them ran
    /// and one waited for its input or output.
    pub disk: Duration,
    /// For the disk while it moved none of their bytes: not credited.
    pub unanswered: Duration,
}

/// What one look at a run's group came to since the look before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Credit {
    processor: Duration,
    disk: Duration,
    unanswered: Duration,
}

impl Credit {
    /// What it credits.
    fn credited(self) -> Duration {
        self.processor.saturating_add(self.disk)
    }
}

/// What a look at a run's group read: each total the most it ever was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Look {
    processor: Duration,
    disk: Duration,
    memory: Duration,
    /// The most bytes its processes were seen to have moved.
    moved: u64,
}

/// A run's group's `full` totals, as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Totals {
    processor: Duration,
    disk: Duration,
    memory: Duration,
}

/// Whether the disk answered between two looks at a run's group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answered {
    /// The run ended: its programs' input and output were done.
    Ended,
    /// Its processes have moved this many bytes, as read now.
    Moved(u64),
    /// Their bytes could not be read: the wait is neither credited nor
    /// said unanswered.
    Unknown,
}

/// The runs under way, each in its group, and what their programs waited
/// for in all.
#[derive(Debug, Default)]
pub(crate) struct Runs {
    /// Each run's group and its last look, by the run's helper.
    watched: BTreeMap<u32, (Group, Look)>,
    /// What they waited for in all, the runs ended since the build began
    /// among them.
    stalled: Stalled,
}

impl Runs {
    /// The run whose helper is `helper`, its programs in `group`, watched
    /// from now on: the group is new, its totals nought. A run of the same
    /// helper's id still watched -- its end never told, and its id given
    /// to this one -- is watched no more, and its group handed back to be
    /// taken away.
    pub(crate) fn watch(&mut self, helper: u32, group: Group) -> Option<Group> {
        self.watched
            .insert(helper, (group, Look::default()))
            .map(|(group, _)| group)
    }

    /// Whether the run of `helper` is watched.
    pub(crate) fn watches(&self, helper: u32) -> bool {
        self.watched.contains_key(&helper)
    }

    /// Every run's group looked at now, its processes' bytes read under
    /// `processes` (`/proc`), the run of `ended`, which has ended, last --
    /// its group handed back to be taken away -- and what they waited for
    /// in all. A group that cannot be read is credited nothing, and why is
    /// handed to `unread`.
    pub(crate) fn looked(
        &mut self,
        processes: &Path,
        ended: Option<u32>,
        unread: &dyn Fn(String),
    ) -> (Stalled, Option<Group>) {
        let mut most = Credit::default();
        for (helper, (group, before)) in &mut self.watched {
            let answered = if Some(*helper) == ended {
                Answered::Ended
            } else {
                moved(group, processes, unread)
            };
            match pressure(group) {
                Ok(totals) => {
                    let (credit, after) = credit(*before, totals, answered);
                    *before = after;
                    if credit.credited() > most.credited() {
                        most = Credit {
                            unanswered: most.unanswered.max(credit.unanswered),
                            ..credit
                        };
                    } else {
                        most.unanswered = most.unanswered.max(credit.unanswered);
                    }
                }
                Err(error) => unread(format!(
                    "the waits of the sandbox's programs for the machine are not counted: {}",
                    atomos_error::said(&error)
                )),
            }
        }
        let stalled = &mut self.stalled;
        stalled.processor = stalled.processor.saturating_add(most.processor);
        stalled.disk = stalled.disk.saturating_add(most.disk);
        stalled.unanswered = stalled.unanswered.saturating_add(most.unanswered);
        let gone = ended
            .and_then(|helper| self.watched.remove(&helper))
            .map(|(group, _)| group);
        (*stalled, gone)
    }
}

/// What a look at a run's group credits, its look before `before`, its
/// totals now `now` and its disk `answered` or not -- and its look after.
/// A total that went back credits nothing, and is not counted again as it
/// grows back to the most it was. The disk's wait is less what the wait
/// for memory came to in the same span.
fn credit(before: Look, now: Totals, answered: Answered) -> (Credit, Look) {
    let waited = now
        .disk
        .saturating_sub(before.disk)
        .saturating_sub(now.memory.saturating_sub(before.memory));
    let mut credit = Credit {
        processor: now.processor.saturating_sub(before.processor),
        ..Credit::default()
    };
    let mut moved = before.moved;
    match answered {
        Answered::Ended => credit.disk = waited,
        Answered::Moved(now) if now > before.moved => {
            credit.disk = waited;
            moved = now;
        }
        Answered::Moved(_) => credit.unanswered = waited,
        Answered::Unknown => {}
    }
    let after = Look {
        processor: before.processor.max(now.processor),
        disk: before.disk.max(now.disk),
        memory: before.memory.max(now.memory),
        moved,
    };
    (credit, after)
}

/// A run's group's waits for a processor, for the disk and for memory:
/// each pressure file's `full` total, nought where the kernel keeps no
/// `full` line for it (the processor's before Linux 5.13).
///
/// # Errors
///
/// What reading a pressure file met.
fn pressure(group: &Group) -> Result<Totals, atomos_syscall_process::control_group::Error> {
    let full = |resource| {
        group
            .pressure(resource)
            .map(|pressure| pressure.full.map_or(Duration::ZERO, |full| full.total))
    };
    Ok(Totals {
        processor: full(Resource::Processor)?,
        disk: full(Resource::Disk)?,
        memory: full(Resource::Memory)?,
    })
}

/// The bytes the processes in `group` have moved between them and storage
/// as `processes` says them, or unknown where the group or a process's
/// bytes cannot be read, why handed to `unread`. Passed over: a process that
/// ended since the group was listed -- its reaper has its bytes once it
/// reaps it --, and one whose bytes the kernel keeps from the build: the
/// sandbox's own processes, made undumpable so that no process of the
/// person's reads them (`sandbox::undumpable`), which run the programs and
/// reap them. The programs' bytes are read while they run; those of one
/// that ended between two looks go with it to its reaper, unread, and are
/// no movement the disk is credited by -- a credit missed, never one too
/// many (measurement 0530).
fn moved(group: &Group, processes: &Path, unread: &dyn Fn(String)) -> Answered {
    let said = |why: String| {
        unread(format!(
            "the bytes of the sandbox's programs are not read, and their waits for the disk \
             not credited: {why}"
        ));
        Answered::Unknown
    };
    let listed = match group.processes() {
        Ok(listed) => listed,
        Err(error) => return said(atomos_error::said(&error)),
    };
    let mut total = 0_u64;
    for pid in listed {
        match atomos_syscall_process::proc_pid::storage(processes, pid) {
            Ok(Some(storage)) => total = total.saturating_add(storage.moved()),
            Ok(None) => return said(format!("process {pid}'s io says no bytes")),
            // Gone, or going: its directory, or its file once opened; or
            // kept from the build.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) || atomos_syscall_process::Errno::from_io_error(&error)
                    == Some(atomos_syscall_process::Errno::SRCH) => {}
            Err(error) => {
                return said(format!(
                    "process {pid}'s io: {}",
                    atomos_error::said(&error)
                ));
            }
        }
    }
    Answered::Moved(total)
}

#[cfg(test)]
mod tests {
    //! The reader over the kernel's texts as a test lays them: each source,
    //! one missing, a total that goes back, a disk that answers and one
    //! that does not, several runs at once.

    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Duration;

    use atomos_syscall_process::control_group::Group;

    use super::{Answered, Credit, Look, Runs, Stalled, Totals, credit};

    /// A stand-in run's group under `root`, named `name`, its processes and
    /// their `io` under `root/processes`, and its pressure.
    struct Laid {
        group: Group,
        processes: std::path::PathBuf,
    }

    impl Laid {
        fn at(root: &Path, name: &str) -> Self {
            let group = Group::at(root.join("groups").join(name));
            std::fs::create_dir_all(group.path()).expect("made");
            let processes = root.join("processes");
            std::fs::create_dir_all(&processes).expect("made");
            let laid = Self { group, processes };
            laid.pressure(0, 0);
            laid.holds(&[]);
            laid
        }

        /// Its `full` totals, in milliseconds; memory's nought.
        fn pressure(&self, processor: u64, disk: u64) {
            self.pressures(processor, disk, 0);
        }

        /// Its `full` totals, in milliseconds.
        fn pressures(&self, processor: u64, disk: u64, memory: u64) {
            for (file, full) in [
                ("cpu.pressure", processor),
                ("io.pressure", disk),
                ("memory.pressure", memory),
            ] {
                std::fs::write(
                    self.group.path().join(file),
                    format!(
                        "some avg10=0.00 avg60=0.00 avg300=0.00 total={}\n\
                         full avg10=0.00 avg60=0.00 avg300=0.00 total={}\n",
                        full * 1000 + 7,
                        full * 1000
                    ),
                )
                .expect("laid");
            }
        }

        /// The processes it holds, each with the bytes it moved.
        fn holds(&self, processes: &[(u32, u64)]) {
            let listed: Vec<String> = processes.iter().map(|(pid, _)| pid.to_string()).collect();
            let listed = format!("{}\n", listed.join("\n"));
            std::fs::write(self.group.path().join("cgroup.procs"), listed).expect("laid");
            for (pid, bytes) in processes {
                let directory = self.processes.join(pid.to_string());
                std::fs::create_dir_all(&directory).expect("made");
                std::fs::write(
                    directory.join("io"),
                    format!("rchar: 1\nwchar: 1\nread_bytes: {bytes}\nwrite_bytes: 0\n"),
                )
                .expect("laid");
            }
        }
    }

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    /// Looks at `runs`, `ended` last, and answers what they came to and
    /// the reasons said.
    fn looked(runs: &mut Runs, processes: &Path, ended: Option<u32>) -> (Stalled, Vec<String>) {
        let (stalled, _, said) = looked_handing_back(runs, processes, ended);
        (stalled, said)
    }

    /// [`looked`], and the group of the run that ended handed back.
    fn looked_handing_back(
        runs: &mut Runs,
        processes: &Path,
        ended: Option<u32>,
    ) -> (Stalled, Option<Group>, Vec<String>) {
        let said = Mutex::new(Vec::new());
        let (stalled, gone) = runs.looked(processes, ended, &|why| said.lock().unwrap().push(why));
        (stalled, gone, said.into_inner().unwrap())
    }

    /// Verifies: REQ-BUILD-767. Technique: partition. Oracle: specification
    /// (psi.rst: `full` is credited, `some` never; a disk wait only while
    /// bytes move or once the run ended; a total that goes back credits
    /// nothing and is not counted twice as it grows back).
    #[test]
    fn a_look_credits_full_waits_and_a_disk_wait_only_while_bytes_move() {
        let at = |processor, disk, moved| Look {
            processor: ms(processor),
            disk: ms(disk),
            memory: Duration::ZERO,
            moved,
        };
        let now = |processor, disk, memory| Totals {
            processor: ms(processor),
            disk: ms(disk),
            memory: ms(memory),
        };
        // A processor's wait is credited whatever the disk does.
        assert_eq!(
            credit(at(100, 0, 0), now(400, 0, 0), Answered::Moved(0)),
            (
                Credit {
                    processor: ms(300),
                    ..Credit::default()
                },
                at(400, 0, 0)
            )
        );
        // The disk moved bytes: its wait credited.
        assert_eq!(
            credit(at(0, 50, 10), now(0, 80, 0), Answered::Moved(11)),
            (
                Credit {
                    disk: ms(30),
                    ..Credit::default()
                },
                at(0, 80, 11)
            )
        );
        // It moved none: the wait is unanswered, not credited.
        assert_eq!(
            credit(at(0, 50, 10), now(0, 80, 0), Answered::Moved(10)),
            (
                Credit {
                    unanswered: ms(30),
                    ..Credit::default()
                },
                at(0, 80, 10)
            )
        );
        // Fewer than the most seen -- a process reaped between two reads,
        // its bytes not yet its reaper's -- moved none.
        assert_eq!(
            credit(at(0, 50, 10), now(0, 80, 0), Answered::Moved(4)).0,
            Credit {
                unanswered: ms(30),
                ..Credit::default()
            }
        );
        // The run ended: its input and output were done.
        assert_eq!(
            credit(at(0, 50, 10), now(0, 80, 0), Answered::Ended).0,
            Credit {
                disk: ms(30),
                ..Credit::default()
            }
        );
        // Of a wait for the disk, what was a wait for memory as well -- a
        // run reading back what the kernel took from it -- is left out.
        let (thrashed, after) = credit(at(0, 50, 10), now(0, 80, 20), Answered::Moved(11));
        assert_eq!(
            thrashed,
            Credit {
                disk: ms(10),
                ..Credit::default()
            }
        );
        assert_eq!(after.memory, ms(20));
        assert_eq!(
            credit(after, now(0, 90, 60), Answered::Moved(12)).0,
            Credit::default(),
            "more waited for memory than for the disk: nothing"
        );
        // Its bytes unknown: neither.
        assert_eq!(
            credit(at(0, 50, 10), now(0, 80, 0), Answered::Unknown),
            (Credit::default(), at(0, 80, 10))
        );
        // A total that went back credits nothing; growing back to the most
        // it was, nothing again; past it, only what is past.
        let (went_back, after) = credit(at(400, 80, 0), now(100, 20, 0), Answered::Ended);
        assert_eq!((went_back, after), (Credit::default(), at(400, 80, 0)));
        let (back, after) = credit(after, now(400, 80, 0), Answered::Ended);
        assert_eq!(back, Credit::default());
        assert_eq!(
            credit(after, now(450, 90, 0), Answered::Ended).0,
            Credit {
                processor: ms(50),
                disk: ms(10),
                unanswered: Duration::ZERO
            }
        );
    }

    /// Verifies: REQ-BUILD-767. Technique: scenario. Oracle: specification
    /// (each source read from its file; a run's group looked at last as it
    /// ends and handed back; a missing pressure file credits nothing and
    /// says why; unreadable bytes neither credit nor leave unanswered).
    #[test]
    fn the_runs_groups_are_read_from_the_kernel_s_files_and_a_missing_one_credits_nothing() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let run = Laid::at(root.path(), "atomos-run-1-0");
        let processes = run.processes.clone();
        let mut runs = Runs::default();
        runs.watch(4242, run.group.clone());
        assert!(runs.watches(4242) && !runs.watches(4243));
        run.holds(&[(4242, 0), (4243, 4096)]);
        run.pressure(1200, 300);
        let (stalled, said) = looked(&mut runs, &processes, None);
        assert_eq!(
            stalled,
            Stalled {
                processor: ms(1200),
                disk: ms(300),
                unanswered: Duration::ZERO
            },
            "{said:?}"
        );
        // Waits on, its bytes still: the disk's wait unanswered.
        run.pressure(1500, 900);
        assert_eq!(
            looked(&mut runs, &processes, None).0,
            Stalled {
                processor: ms(1500),
                disk: ms(300),
                unanswered: ms(600)
            }
        );
        // A process ended since the group was listed is passed over, and
        // one whose bytes the kernel keeps from the build, the sandbox's
        // own, as well.
        run.holds(&[(4242, 0), (4243, 8192), (4244, 4096)]);
        std::fs::remove_dir_all(processes.join("4242")).expect("removed");
        std::fs::set_permissions(
            processes.join("4244").join("io"),
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .expect("kept from the test");
        run.pressure(1500, 1000);
        assert_eq!(looked(&mut runs, &processes, None).0.disk, ms(400));
        // A process whose bytes say nothing: unknown, said.
        std::fs::write(processes.join("4243").join("io"), "rchar: 1\n").expect("laid");
        run.pressure(1500, 1100);
        let (stalled, said) = looked(&mut runs, &processes, None);
        assert_eq!((stalled.disk, stalled.unanswered), (ms(400), ms(600)));
        assert!(
            said.iter()
                .any(|why| why.ends_with("process 4243's io says no bytes")),
            "{said:?}"
        );
        // A process whose bytes the kernel refuses -- here a directory
        // where its file is -- and a group whose list cannot be read:
        // unknown, said.
        std::fs::remove_file(processes.join("4243").join("io")).expect("removed");
        std::fs::create_dir(processes.join("4243").join("io")).expect("made");
        let (_, said) = looked(&mut runs, &processes, None);
        assert!(
            said.iter().any(|why| why.contains("process 4243's io: ")),
            "{said:?}"
        );
        std::fs::remove_file(run.group.path().join("cgroup.procs")).expect("removed");
        let (_, said) = looked(&mut runs, &processes, None);
        assert!(
            said.iter().any(|why| why.starts_with(
                "the bytes of the sandbox's programs are not read, and their waits for the disk \
                 not credited: "
            )),
            "{said:?}"
        );
        // A pressure file the kernel does not keep: nothing credited, said.
        std::fs::remove_file(run.group.path().join("io.pressure")).expect("removed");
        let (again, said) = looked(&mut runs, &processes, None);
        assert_eq!(again, stalled);
        assert!(
            said.iter().any(|why| why.starts_with(
                "the waits of the sandbox's programs for the machine are not counted: "
            )),
            "{said:?}"
        );
        // Its run ended: the disk's wait since credited, its group handed
        // back and watched no more.
        run.pressure(1600, 1300);
        let (stalled, gone, _) = looked_handing_back(&mut runs, &processes, Some(4242));
        assert_eq!(
            gone.map(|group| group.path().to_path_buf()),
            Some(run.group.path().to_path_buf())
        );
        assert_eq!(
            stalled,
            Stalled {
                processor: ms(1600),
                disk: ms(600),
                unanswered: ms(600)
            }
        );
        assert!(!runs.watches(4242));
        assert_eq!(
            looked(&mut runs, &processes, None).0,
            stalled,
            "nothing more"
        );
    }

    /// Verifies: REQ-BUILD-767. Technique: fault-injection. Oracle:
    /// specification (a helper's id the kernel gave the next run while the
    /// last run's end was never told: the last run's group is handed back
    /// to be taken away, never left watched under the next run's id).
    #[test]
    fn a_helper_s_id_given_again_hands_back_the_group_of_the_run_it_was() {
        let mut runs = Runs::default();
        let (first, second) = (Group::at("/first"), Group::at("/second"));
        assert_eq!(runs.watch(7, first.clone()), None);
        assert_eq!(runs.watch(7, second), Some(first));
        assert!(runs.watches(7));
    }

    /// Verifies: REQ-BUILD-767. Technique: scenario. Oracle: specification
    /// (two runs waiting in the same seconds are credited one run's waits,
    /// the one that came to the most, never their sum).
    #[test]
    fn two_runs_at_once_are_credited_the_one_that_waited_the_most() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let one = Laid::at(root.path(), "atomos-run-1-0");
        let other = Laid::at(root.path(), "atomos-run-1-1");
        let mut runs = Runs::default();
        runs.watch(1, one.group.clone());
        runs.watch(2, other.group.clone());
        one.holds(&[(1, 10)]);
        other.holds(&[(2, 0)]);
        one.pressure(700, 100);
        other.pressure(900, 0);
        assert_eq!(
            looked(&mut runs, &one.processes, None).0,
            Stalled {
                processor: ms(900),
                disk: Duration::ZERO,
                unanswered: Duration::ZERO
            },
            "the other's 900 ms, not 1.7 s"
        );
        one.pressure(1700, 200);
        other.pressure(1000, 0);
        assert_eq!(
            looked(&mut runs, &one.processes, None).0,
            Stalled {
                processor: ms(1900),
                disk: Duration::ZERO,
                unanswered: ms(100)
            },
            "the one's 1 s and its disk's 100 ms without a byte"
        );
    }
}
