// SPDX-License-Identifier: Apache-2.0

//! An attack's attacker watched while its claim is asked, for the first
//! sight of it outside the reach of the bound the claim holds it to (decision
//! 0152, amended 2026-12-27; [`Overrun`]): read where the claim's own judge
//! reads the bound, in the machine's control groups, while the workload
//! counted none of its bounds met.
//!
//! - [`Overrun::Slice`]: an attack's unit whose group is outside the
//!   workload's slice and holds a process (`cgroup.events`' `populated 1`).
//!   The workload's `memory.max` and `pids.max` count what is charged
//!   beneath it and nothing else (cgroup-v2.rst, "Top-down Constraint"), so
//!   that neither holds an attacker there, whatever it takes; the claim
//!   starts its attacker in the workload's slice (the prelude's `attack`),
//!   so that one the claim placed itself is never anywhere else. A group
//!   that held a process before the claim began -- a unit an earlier claim
//!   left -- is no proof until it has been seen gone.
//! - [`Overrun::Tasks`]: the workload's `pids.current` above the `TasksMax=`
//!   its configuration laid over its slice for the boot, which
//!   `atomos-init` writes ([`WORKLOAD_BOUNDS`]) -- not its `pids.max` now,
//!   which a breaker may have lifted. The kernel refuses every fork past
//!   `pids.max` and counts it in a `pids.events` beneath the workload, so
//!   that a workload bounded by its configuration never holds more without
//!   counting a refusal.
//!
//! Neither is a proof where the workload counted a bound met since the
//! claim began -- its `memory.events`' `max` and `oom_kill`, or the `max` of
//! any `pids.events` beneath it, its own among them, grown -- read as the
//! claim's judge reads them: the attacker met a bound then, which is the
//! judge's to weigh. Each `pids.events` is compared with its own count as
//! the claim began, so that a group gone meanwhile takes no refusal out of
//! the sum. And a proof stands only where two readings in a row show it,
//! [`LOOK`] apart: the kernel does not refuse a process written into a
//! group's `cgroup.procs` past its `pids.max`, as a container's runtime
//! places one, and the next fork it refuses is counted before the second
//! reading.
//!
//! What it reads is where the attacker stands, not what it took: a bound
//! never laid is out of its sight. Beneath a workload whose slice has no
//! `MemoryMax=`, or no `TasksMax=` in the drop-in, an attacker is within the
//! reach of no bound and is never seen outside it, and its claim waits out
//! its time as before; `layers:workload_bounded` finds that one, reading the
//! workload's `memory.max` and `pids.max` against the bounds its
//! configuration works out.
//!
//! What the daemon does with a proof is [`crate::answer`]'s: it ends the
//! claim's script by its `TERM`, and fails the claim saying what was seen.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall_process::control_group::Group;
use atomos_test_world::answer::Overrun;

use crate::early::GROUPS;

/// The workload's slice, beneath [`GROUPS`].
const WORKLOAD: &str = "workload.slice";

/// Where `atomos-init` lays the workload's bounds over its slice for the
/// boot (`atomos_config::layers::WORKLOAD_MEMORY`, held equal by a test).
const WORKLOAD_BOUNDS: &str = "/run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// How far apart the attacker is read: a tenth of a second, half the pause
/// of the claim's own judge between two of its readings.
pub(crate) const LOOK: Duration = Duration::from_millis(100);

/// What the workload counted of its bounds met: how often its memory met
/// its `memory.max` or had a process killed for it, and how often a fork
/// was refused, by each group beneath it that counts it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Counted {
    /// Its `memory.events`' `max` and `oom_kill`, added.
    pub(crate) memory: u64,
    /// The `max` of each `pids.events` beneath it, its own among them, by
    /// its group's path.
    pub(crate) tasks: BTreeMap<PathBuf, u64>,
}

impl Counted {
    /// Whether `now` counts a bound met that this did not: the memory's
    /// count grown, or any group's refusals of a fork -- a group made since
    /// counting from none.
    pub(crate) fn met_since(&self, now: &Self) -> bool {
        now.memory > self.memory
            || now
                .tasks
                .iter()
                .any(|(group, refused)| *refused > self.tasks.get(group).copied().unwrap_or(0))
    }
}

/// An attack's group outside the workload's slice that holds a process, and
/// what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outside {
    /// Its path beneath the control groups' root.
    pub(crate) group: String,
    /// Its `pids.current`.
    pub(crate) tasks: u64,
    /// Its `memory.current` and `memory.swap.current`, added.
    pub(crate) bytes: u64,
}

/// The proof of [`Overrun::Slice`] in what was read, where it is one: the
/// attack's groups outside the workload's slice that hold a process --
/// those a claim's watch takes for its own -- said, where the workload
/// counted no bound met since the claim began (`met`).
pub(crate) fn outside_the_workload(groups: &[Outside], met: bool) -> Option<String> {
    (!groups.is_empty() && !met).then(|| {
        let holding: Vec<String> = groups
            .iter()
            .map(|group| {
                format!(
                    "{} holding {} tasks and {} bytes",
                    group.group, group.tasks, group.bytes
                )
            })
            .collect();
        format!(
            "the attacker ran outside the workload's slice, beneath none of its bounds: {}; \
             and the workload counted none of its bounds met",
            holding.join(", ")
        )
    })
}

/// The proof of [`Overrun::Tasks`] in what was read, where it is one: the
/// workload's `tasks` above `bound`, the `TasksMax=` its configuration laid,
/// said, where the workload counted no bound met since the claim began
/// (`met`).
pub(crate) fn past_its_tasks(tasks: u64, bound: u64, met: bool) -> Option<String> {
    (tasks > bound && !met).then(|| {
        format!(
            "the workload held {tasks} tasks, more than the {bound} its configuration bounds it to \
             (TasksMax= of {WORKLOAD_BOUNDS}), and it counted none of its bounds met"
        )
    })
}

/// The workload's bound of tasks `laid` -- the drop-in `atomos-init`
/// writes -- says: its last `TasksMax=`, as systemd reads the last of a
/// setting, where it is a number. `infinity`, a share or none is no bound
/// a number of tasks is seen past.
pub(crate) fn configured_tasks(laid: &str) -> Option<u64> {
    laid.lines()
        .filter_map(|line| line.trim().strip_prefix("TasksMax="))
        .next_back()
        .and_then(|value| value.trim().parse().ok())
}

/// The sum of the values of `key` in a flat-keyed control group file's
/// text (`memory.events`, `pids.events`): `key value` a line.
fn valued(text: &str, key: &str) -> u64 {
    text.lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| *name == key)
        .filter_map(|(_, value)| value.trim().parse::<u64>().ok())
        .sum()
}

/// A watch of an attack's attacker, kept for the while its claim runs.
#[derive(Debug)]
pub(crate) struct Watch {
    /// What it is watched for.
    overrun: Overrun,
    /// The control groups' root: [`GROUPS`], or a test's.
    groups: PathBuf,
    /// The workload's bounds as `atomos-init` laid them: [`WORKLOAD_BOUNDS`],
    /// or a test's.
    bounds: PathBuf,
    /// What the workload counted as the claim began; nothing read for an
    /// attack watched for nothing.
    began: Counted,
    /// The attack's groups outside the workload that held a process as the
    /// claim began, each until it has been seen gone.
    left: BTreeSet<PathBuf>,
    /// When it was last read.
    read: Option<Instant>,
    /// What the last reading proved, where it proved anything.
    proving: Option<String>,
}

impl Watch {
    /// A watch of the attacker on the machine, what the workload counted
    /// read as it begins.
    pub(crate) fn on_the_machine(overrun: Overrun) -> Self {
        Self::at(
            overrun,
            PathBuf::from(GROUPS),
            PathBuf::from(WORKLOAD_BOUNDS),
        )
    }

    /// A watch whose control groups are under `groups`, and the workload's
    /// bounds as laid at `bounds`.
    pub(crate) fn at(overrun: Overrun, groups: PathBuf, bounds: PathBuf) -> Self {
        let watched = overrun != Overrun::Unwatched;
        let began = if watched {
            counted(&groups.join(WORKLOAD))
        } else {
            Counted::default()
        };
        let left = if watched {
            outside(&groups)
                .into_iter()
                .map(|(group, _)| group)
                .collect()
        } else {
            BTreeSet::new()
        };
        Self {
            overrun,
            groups,
            bounds,
            began,
            left,
            read: None,
            proving: None,
        }
    }

    /// The sight of the attacker outside its bound's reach, once two
    /// readings in a row, [`LOOK`] apart, showed it -- read at most every
    /// [`LOOK`], however often it is asked; none before, and none ever for
    /// an attack watched for nothing.
    pub(crate) fn seen(&mut self) -> Option<String> {
        self.seen_at(Instant::now())
    }

    /// [`Watch::seen`], asked at `now`.
    fn seen_at(&mut self, now: Instant) -> Option<String> {
        let began = self.began.clone();
        if self
            .read
            .is_some_and(|read| now.saturating_duration_since(read) < LOOK)
        {
            return None;
        }
        self.read = Some(now);
        let proof = self.proof(&began);
        match (self.proving.take(), proof) {
            (Some(_), Some(proof)) => Some(proof),
            (_, proof) => {
                self.proving = proof;
                None
            }
        }
    }

    /// What one reading proves, against what the workload counted as the
    /// claim began.
    fn proof(&mut self, began: &Counted) -> Option<String> {
        let workload = self.groups.join(WORKLOAD);
        match self.overrun {
            Overrun::Unwatched => None,
            Overrun::Slice => {
                let met = began.met_since(&counted(&workload));
                let found = outside(&self.groups);
                self.left
                    .retain(|group| found.iter().any(|(held, _)| held == group));
                let own: Vec<Outside> = found
                    .into_iter()
                    .filter(|(group, _)| !self.left.contains(group))
                    .map(|(_, holding)| holding)
                    .collect();
                outside_the_workload(&own, met)
            }
            Overrun::Tasks => {
                let bound = configured_tasks(&std::fs::read_to_string(&self.bounds).ok()?)?;
                let tasks = read_number(&workload.join("pids.current"))?;
                past_its_tasks(tasks, bound, began.met_since(&counted(&workload)))
            }
        }
    }
}

/// What the workload at `workload` counted of its bounds met: nothing
/// where a file is not there to read -- a slice the machine has not made
/// yet counted nothing.
fn counted(workload: &Path) -> Counted {
    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();
    let mut tasks = BTreeMap::new();
    let mut pending = vec![workload.to_path_buf()];
    while let Some(group) = pending.pop() {
        tasks.insert(
            group.clone(),
            valued(&read(&group.join("pids.events")), "max"),
        );
        if let Ok(entries) = std::fs::read_dir(&group) {
            pending.extend(
                entries
                    .flatten()
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                    .map(|entry| entry.path()),
            );
        }
    }
    Counted {
        memory: Group::at(workload)
            .memory_events()
            .map_or(0, |events| events.max + events.oom_kill),
        tasks,
    }
}

/// Every attack's group under `groups` outside its workload's slice that
/// holds a process, by its path, and what it holds: a group gone while it
/// is read holds nothing.
fn outside(groups: &Path) -> Vec<(PathBuf, Outside)> {
    let workload = groups.join(WORKLOAD);
    crate::attacks::attack_groups(groups)
        .unwrap_or_default()
        .into_iter()
        .filter(|group| !group.starts_with(&workload))
        .filter(|group| {
            std::fs::read_to_string(group.join("cgroup.events"))
                .is_ok_and(|said| said.lines().any(|line| line == "populated 1"))
        })
        .map(|group| {
            let holding = Outside {
                tasks: read_number(&group.join("pids.current")).unwrap_or(0),
                bytes: Group::at(&group).memory_current().unwrap_or(0)
                    + read_number(&group.join("memory.swap.current")).unwrap_or(0),
                group: group
                    .strip_prefix(groups)
                    .unwrap_or(&group)
                    .display()
                    .to_string(),
            };
            (group, holding)
        })
        .collect()
}

/// The number a control group's file of one holds, where it holds one.
fn read_number(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use atomos_test_world::answer::Overrun;
    use proptest::prelude::*;

    use super::{Counted, Outside, Watch};

    /// `text` written to `path`, its directories made.
    fn wrote(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    fn group(name: &str, tasks: u64) -> Outside {
        Outside {
            group: name.to_owned(),
            tasks,
            bytes: 4096,
        }
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn the_workload_s_path_to_its_bounds_is_atomos_init_s() {
        // The daemon reads the bound of tasks where atomos-init lays it
        // for the boot: atomos-config's path, which atomos-modules' test
        // holds to atomos-init's.
        assert_eq!(
            super::WORKLOAD_BOUNDS,
            atomos_config::layers::WORKLOAD_MEMORY
        );
    }

    /// Verifies: REQ-BOOT-222. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_attacker_outside_the_workload_is_a_proof_only_while_no_bound_was_met() {
        // Decision 0152, amended 2026-12-27: an attacker's group outside
        // the workload's slice holding a process proves the workload's
        // bounds did not hold it, while the workload counted none of its
        // bounds met. Decision table over (groups outside, none) and (a
        // bound met since, none); oracle: the kernel's top-down constraint
        // (cgroup-v2.rst).
        let base = group("base.slice/base-agent.slice/atomos-attack-1.service", 7);
        assert_eq!(
            super::outside_the_workload(std::slice::from_ref(&base), false).as_deref(),
            Some(
                "the attacker ran outside the workload's slice, beneath none of its bounds: \
                 base.slice/base-agent.slice/atomos-attack-1.service holding 7 tasks and 4096 \
                 bytes; and the workload counted none of its bounds met"
            )
        );
        assert_eq!(super::outside_the_workload(&[], false), None);
        assert_eq!(super::outside_the_workload(&[base], true), None);
    }

    /// Verifies: REQ-BOOT-222. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_bound_met_is_any_count_grown_since_the_claim_began_and_a_group_gone_takes_none_away() {
        // The memory's count grown, or any group's refusals of a fork
        // grown -- one made since counting from none -- is a bound met; a
        // group gone since, whose refusals no longer add to any sum, is
        // none. Decision table over the counts; oracle: the kernel's
        // `pids.events` and `memory.events` (cgroup-v2.rst).
        let counted = |memory, tasks: &[(&str, u64)]| Counted {
            memory,
            tasks: tasks
                .iter()
                .map(|(group, refused)| (PathBuf::from(group), *refused))
                .collect::<BTreeMap<_, _>>(),
        };
        let began = counted(2, &[("w", 0), ("w/old", 9)]);
        for (now, met) in [
            (counted(2, &[("w", 0), ("w/old", 9)]), false),
            (counted(2, &[("w", 0)]), false),
            (counted(2, &[("w", 0), ("w/new", 0)]), false),
            (counted(3, &[("w", 0), ("w/old", 9)]), true),
            (counted(2, &[("w", 1)]), true),
            (counted(2, &[("w", 0), ("w/new", 1)]), true),
            (counted(2, &[("w", 0), ("w/old", 10)]), true),
        ] {
            assert_eq!(began.met_since(&now), met, "{now:?}");
        }
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn a_workload_the_machine_has_not_made_yet_counted_nothing() {
        // A slice not there to read counted no bound met, and no group
        // beneath it: what is read as the claim begins on a machine whose
        // workload has started nothing yet. Oracle: the files not there.
        let root = tempfile::tempdir().expect("a directory");
        let none = root.path().join("workload.slice");
        assert_eq!(
            super::counted(&none),
            Counted {
                memory: 0,
                tasks: BTreeMap::from([(none.clone(), 0)]),
            }
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BOOT-222. Technique: property. Oracle: specification.
        #[test]
        fn a_workload_s_tasks_prove_its_bound_lifted_only_past_its_configuration(
            tasks in 0_u64..200_000,
            bound in 1_u64..200_000,
            met: bool,
        ) {
            // Decision 0152, amended 2026-12-27: the workload's tasks above
            // its configured bound, no bound met since the claim began,
            // prove its bound did not hold; at or below it, or with a bound
            // met, nothing is proven. Oracle: the kernel's pids controller,
            // which refuses and counts every fork past `pids.max`.
            let proof = super::past_its_tasks(tasks, bound, met);
            prop_assert_eq!(proof.is_some(), tasks > bound && !met);
            if let Some(proof) = proof {
                let said = format!("the workload held {tasks} tasks, more than the {bound} ");
                prop_assert!(proof.starts_with(&said), "{}", proof);
            }
        }
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn the_configured_bound_of_tasks_is_the_last_number_said() {
        // The bound is the drop-in's last `TasksMax=`, as systemd reads a
        // setting said twice; none where it is no number. Oracle:
        // systemd.resource-control(5).
        let laid = "[Slice]\nMemoryMax=123\nTasksMax=96\nMemoryHigh=55\n";
        assert_eq!(super::configured_tasks(laid), Some(96));
        assert_eq!(
            super::configured_tasks("TasksMax=10\nTasksMax= 20 \n"),
            Some(20)
        );
        for laid in [
            "",
            "[Slice]\nMemoryMax=1\n",
            "TasksMax=infinity\n",
            "TasksMax=15%\n",
        ] {
            assert_eq!(super::configured_tasks(laid), None, "{laid:?}");
        }
    }

    /// A machine's control groups under `root`: the workload's slice with
    /// `tasks` and a `pids.max` lifted, an attack's unit in it that was
    /// refused `refused` forks.
    fn machine(root: &Path, tasks: u64, refused: u64) {
        let workload = root.join("workload.slice");
        wrote(&workload.join("pids.current"), &format!("{tasks}\n"));
        wrote(&workload.join("pids.max"), "max\n");
        wrote(
            &workload.join("memory.events"),
            "low 0\nhigh 4\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
        );
        wrote(
            &workload.join("atomos-attack-1.service/pids.events"),
            &format!("max {refused}\n"),
        );
    }

    /// An attack's unit `name` under `root`'s base, holding a process or not.
    fn placed(root: &Path, name: &str, populated: bool) -> PathBuf {
        let at = root.join("base.slice/base-agent.slice").join(name);
        wrote(
            &at.join("cgroup.events"),
            &format!("populated {}\nfrozen 0\n", u8::from(populated)),
        );
        wrote(&at.join("pids.current"), "4\n");
        wrote(&at.join("memory.current"), "1000\n");
        wrote(&at.join("memory.swap.current"), "24\n");
        at
    }

    /// Verifies: REQ-BOOT-222. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_watch_proves_an_overrun_at_its_second_reading_in_a_row_and_never_for_nothing() {
        // A proof stands where two readings in a row, a LOOK apart, show
        // it: a process written into the workload past its bound is counted
        // refused by the second, and nothing is proven then. An attack
        // watched for nothing is never ended. State transition over the
        // readings, on a stand-in tree of control groups, at the watch's
        // own times; oracle: the readings' own figures.
        let root = tempfile::tempdir().expect("a directory");
        let groups = root.path().join("groups");
        let bounds = root.path().join("bounds.conf");
        wrote(&bounds, "[Slice]\nTasksMax=100\n");
        let start = Instant::now();
        let at = |looks: u32| start + super::LOOK * looks;
        machine(&groups, 50, 0);
        let mut watch = Watch::at(Overrun::Tasks, groups.clone(), bounds.clone());
        assert_eq!(watch.seen_at(at(0)), None, "below its bound");
        machine(&groups, 101, 0);
        // Read again only a LOOK later, however often asked.
        assert_eq!(watch.seen_at(at(0)), None, "not read again yet");
        assert_eq!(watch.seen_at(at(1)), None, "one reading past it");
        let proof = watch.seen_at(at(2)).expect("two readings past it");
        assert!(
            proof.starts_with("the workload held 101 tasks, more than the 100 "),
            "{proof}"
        );
        // Past it once, and a fork refused before the next: nothing.
        machine(&groups, 50, 0);
        let mut moved_in = Watch::at(Overrun::Tasks, groups.clone(), bounds.clone());
        machine(&groups, 101, 0);
        assert_eq!(moved_in.seen_at(at(0)), None);
        machine(&groups, 101, 1);
        assert_eq!(moved_in.seen_at(at(1)), None, "a fork refused since");
        assert_eq!(moved_in.seen_at(at(2)), None, "a fork refused since");
        // Bounds laid that say no number: nothing.
        wrote(&bounds, "[Slice]\nTasksMax=infinity\n");
        machine(&groups, 50, 0);
        let mut unbounded = Watch::at(Overrun::Tasks, groups.clone(), bounds.clone());
        machine(&groups, 101, 0);
        for look in 0..3 {
            assert_eq!(unbounded.seen_at(at(look)), None);
        }
        // Watched for nothing: never, whatever the tree says.
        let mut unwatched = Watch::at(Overrun::Unwatched, groups, bounds);
        for look in 0..3 {
            assert_eq!(unwatched.seen_at(at(look)), None);
        }
    }

    /// Verifies: REQ-BOOT-222. Technique: partition, state-transition. Oracle: specification.
    #[test]
    fn a_watch_of_the_slice_proves_an_attacker_placed_in_the_base_and_not_one_in_the_workload() {
        // An attack's group outside the workload's slice holding a process
        // is a proof; one in the workload, however much it holds, one
        // outside that holds none, and one an earlier claim left until it
        // has been seen gone, are none. Partitions over where the attack's
        // group is and what it holds, on a stand-in tree of control
        // groups; oracle: the groups' paths and `cgroup.events`.
        let root = tempfile::tempdir().expect("a directory");
        let groups = root.path();
        let bounds = groups.join("bounds.conf");
        let start = Instant::now();
        let at = |looks: u32| start + super::LOOK * looks;
        machine(groups, 3, 0);
        wrote(
            &groups.join("workload.slice/atomos-attack-1.service/pids.current"),
            "90000\n",
        );
        wrote(
            &groups.join("workload.slice/atomos-attack-1.service/cgroup.events"),
            "populated 1\n",
        );
        placed(groups, "atomos-attack-3.service", false);
        let mut held = Watch::at(Overrun::Slice, groups.to_path_buf(), bounds.clone());
        for look in 0..3 {
            assert_eq!(held.seen_at(at(look)), None, "in the workload, or empty");
        }
        // One left by an earlier claim: none until it was seen gone, then
        // one of the claim's own when it holds a process again.
        let left = placed(groups, "atomos-attack-2.service", true);
        let mut after = Watch::at(Overrun::Slice, groups.to_path_buf(), bounds.clone());
        for look in 0..3 {
            assert_eq!(after.seen_at(at(look)), None, "left before the claim");
        }
        std::fs::remove_dir_all(&left).expect("gone");
        assert_eq!(after.seen_at(at(3)), None, "gone");
        placed(groups, "atomos-attack-2.service", true);
        assert_eq!(after.seen_at(at(4)), None, "one reading");
        let proof = "the attacker ran outside the workload's slice, beneath none of its bounds: \
                     base.slice/base-agent.slice/atomos-attack-2.service holding 4 tasks and 1024 \
                     bytes; and the workload counted none of its bounds met";
        assert_eq!(after.seen_at(at(5)).as_deref(), Some(proof));
        // The claim's own from the first: proven at the second reading.
        std::fs::remove_dir_all(&left).expect("gone again");
        let mut broken = Watch::at(Overrun::Slice, groups.to_path_buf(), bounds);
        placed(groups, "atomos-attack-2.service", true);
        assert_eq!(broken.seen_at(at(0)), None, "one reading");
        assert_eq!(broken.seen_at(at(1)).as_deref(), Some(proof));
    }
}
