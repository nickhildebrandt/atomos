// SPDX-License-Identifier: Apache-2.0

//! What each step of a build that ran cost (roadmap M15.107): what its
//! programs spent of the processor, and, where the build runs in a group
//! delegated to it, the most memory they held.
//!
//! Nothing can be scheduled by measurement without these numbers: the
//! action graph's critical-path priority and its admission by memory
//! (decision 0275, point 6) read them from the build's record, each by the
//! step's key ([`crate::manifest::Step::cost`]).
//!
//! **The clock** is not read here. A step's time is the one its line says,
//! measured once from its beginning to its end -- its result kept, where it
//! ran, and restored, where it came from the cache: what it costs to
//! compute and what it costs to restore (primitivesplan §4.4) -- and the
//! record keeps it in `durations` under the step's key, which the progress
//! says as the step ends ([`crate::progress::Ended`]). The bound sums those
//! times ([`Bound::of`]).
//!
//! **The processor** is the kernel's account of each program the sandbox
//! ran for the step, as `wait4(2)` hands it to the sandbox when it reaps
//! the program's first process: that process's own and every descendant's
//! it waited for, which inside the sandbox is every process, as the
//! namespace's first process reaps them all. It needs no control group, so
//! it is measured wherever a build runs -- an SSH session's scope included
//! ([`crate::sandbox::Sandbox::measured`]). What a step does in the build's
//! own process -- a module's code, a layer kept or restored -- is on the
//! clock alone: the cost of its programs is what a step's own share is,
//! all but a little of a step that runs any.
//!
//! **The memory** needs a control group of the step's own, and a group has
//! `memory.peak` only where the group above hands the memory controller
//! down, which the kernel allows a group that holds no process itself. The
//! build makes groups only where the service manager delegated a group to
//! it -- a scope `systemd-run --user --scope -p Delegate=yes` starts it in,
//! marked `user.delegate` -- and only where that group holds the build
//! alone: it moves itself into [`ENGINE`] beneath it, hands the controller
//! down, and gives each step that runs a group beside [`ENGINE`], which the
//! sandbox moves the step's programs into before they are told to go on.
//! Beneath a group the manager did not delegate -- a person's service unit,
//! a session's scope -- it makes none: that subtree is the manager's.
//! Elsewhere why the memory is not measured is said in the build's summary
//! ([`Accounting::unmeasured`]); a build never fails because it could not
//! measure itself.
//!
//! The memory is `memory.peak`: the most charged to the step's group at
//! once, the page cache its programs read and wrote through included -- an
//! upper bound of what they needed (primitivesplan §4.5, as amended by the
//! coordinator's ruling of 2026-12-24). The kernel keeps no peak of the
//! anonymous memory alone -- `memory.stat`'s `anon` says what is charged
//! now, which is nothing once the programs have ended -- so the bound is
//! the kernel's, from above; how far it stands above a sampled `anon` is to
//! be measured before admission relies on it (roadmap M15.107).
//!
//! **Each run of the sandbox** is given a group of its own where the
//! service manager delegated the build's group to it, whether the build
//! holds it alone or not and whether it measures memory or not -- beneath
//! its step's, where the step has one, so that the step's memory holds it
//! --, and the processor time its programs used is read from it while they
//! run ([`Accounting::processor_time`]), last as the run is reaped, and the
//! group taken away. Elsewhere the reader answers that the runs have no
//! group and why: the answer is the reader's, what a caller makes of it
//! its own.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use atomos_syscall_process::control_group::{Group, Hierarchy};
use atomos_syscall_process::process::ProcessorTime;
use serde::Serialize;

/// The group a build moves itself into, beneath the group of its own it
/// was started in, so that that group holds no process and may hand the
/// memory controller down to its steps' groups.
pub const ENGINE: &str = "atomos-engine";

/// The attribute the service manager marks a group it delegated with
/// (systemd's `user.delegate`, readable by the group's owner).
const DELEGATED: &str = "user.delegate";

/// What a step that ran cost, as the build's record keeps it beside its
/// key; a step from the cache runs no program and has none. Its time on
/// the clock is not here: the record's `durations` keep it, by the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Cost {
    /// What its programs spent of the processor, in user mode and in the
    /// kernel, in microseconds -- none where the build could not measure
    /// it ([`Accounting::unmeasured`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor_microseconds: Option<u64>,
    /// The most memory charged to its programs at once, in bytes, the page
    /// cache they read and wrote through included -- an upper bound of what
    /// they needed: none where the build could not measure it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_peak_bytes: Option<u64>,
}

/// A duration in whole microseconds, as the record keeps one; the largest
/// count for one past it, half a million years.
fn microseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// Why a step's memory, or every step's, could not be measured, or a run's
/// processor time not read from a group of its own: said in the build's
/// summary or answered its reader, never a failure of the build.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A step's group could not be read.
    #[error("the step's group could not be read")]
    Unread(#[source] atomos_syscall_process::control_group::Error),
    /// The build's own group could not be laid out for its steps.
    #[error("the build could not lay its control group {} out for its steps", at.display())]
    Unlaid {
        /// The build's group.
        at: std::path::PathBuf,
        /// What the hierarchy refused.
        #[source]
        source: atomos_syscall_process::control_group::Error,
    },
    /// The build's own group is not delegated to it.
    #[error(
        "the build's control group {} is not delegated to it: run it in a scope of its own to \
         measure its steps' memory, `systemd-run --user --scope -p Delegate=yes atomos build ...`",
        at.display()
    )]
    Undelegated {
        /// The build's group.
        at: std::path::PathBuf,
    },
    /// The build's own group holds other processes than the build.
    #[error(
        "the build's control group {} holds other processes than the build, and only a group \
         that holds none hands the memory controller down: run the build alone in it",
        at.display()
    )]
    Shared {
        /// The build's group.
        at: std::path::PathBuf,
    },
    /// The group above the build's, laid out by an earlier build, hands
    /// the memory controller down no more.
    #[error(
        "the group above the build's, {}, hands no memory controller down",
        at.display()
    )]
    NotHandedDown {
        /// The group above.
        at: std::path::PathBuf,
        /// What the build's group said of its peak.
        #[source]
        source: atomos_syscall_process::control_group::Error,
    },
    /// The build's own group is not given the memory controller.
    #[error("the build's control group {} is not given the memory controller", at.display())]
    WithoutMemory {
        /// The build's group.
        at: std::path::PathBuf,
    },
    /// The build's own group is not delegated to it, so its sandbox's runs
    /// are given no group of their own.
    #[error(
        "the build's control group {} is not delegated to it, so its sandbox's runs are given no \
         group of their own and their processor time is not read from one: run it in a scope of \
         its own, `systemd-run --user --scope -p Delegate=yes atomos build ...`",
        at.display()
    )]
    RunsUngrouped {
        /// The build's group.
        at: std::path::PathBuf,
    },
    /// No group could be made for a run of the sandbox.
    #[error("no group could be made for a run of the sandbox")]
    RunUngrouped(#[source] atomos_syscall_process::control_group::Error),
    /// A run's helper could not be moved into its group.
    #[error("a run's helper could not be moved into its group")]
    RunUnadmitted(#[source] atomos_syscall_process::control_group::Error),
}

/// Where a build's steps are measured, and what of them cannot be, and
/// why: one a build, shared by its run and its sandbox.
#[derive(Debug)]
pub struct Accounting {
    /// Whether the steps' programs' processor time is measured, or why not.
    processor: Result<(), String>,
    /// The group each step's group is made beneath, where the build
    /// measures memory, or why it does not.
    memory: Result<Group, String>,
    /// The group each run's group is made beneath where its step has none,
    /// where the build may make groups -- one the service manager
    /// delegated to it -- or why not.
    laid: Result<Group, String>,
    /// The runs under way, each in its group, and the processor time of
    /// those that ended.
    runs: Mutex<Runs>,
    /// The step running now: what its programs spent, and its group.
    current: Mutex<Option<Current>>,
    /// Why a step that ran had its memory not measured, the first time one
    /// had not.
    unmeasured: Mutex<Option<String>>,
}

/// The step running now.
#[derive(Debug, Default)]
struct Current {
    /// What its programs spent of the processor, as each was reaped.
    spent: Duration,
    /// Its group, which its programs are moved into, where the build
    /// measures memory.
    group: Option<Group>,
    /// Why a program of it was not moved into its group, where one was
    /// not: its group then says less than its programs held.
    missed: Option<String>,
}

/// A step begun ([`Accounting::begin`]): ended by [`Accounting::end`], its
/// group taken away as it is dropped -- there, or where the run is left by
/// a panic before.
#[derive(Debug)]
#[must_use = "a step begun is ended, which takes its group away"]
pub struct Begun<'a> {
    /// What measures it.
    accounting: &'a Accounting,
    /// Its group, or why it has none -- none where the build measures no
    /// memory.
    group: Option<Result<Group, String>>,
}

impl Drop for Begun<'_> {
    /// The step's group taken away, and the step no longer the one
    /// running: a group left behind would stay beneath the build's own
    /// until the service manager stops its scope, said in the log where the
    /// kernel would not let it go.
    fn drop(&mut self) {
        drop(self.accounting.now().take());
        if let Some(Ok(group)) = self.group.take() {
            taken_away(group);
        }
    }
}

/// Why nothing of a build's steps but their time on the clock was
/// measured, or what of them was not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmeasured {
    /// Why its steps' processor time is not known, where it is not.
    pub processor: Option<String>,
    /// Why their memory is not known, where it is not.
    pub memory: Option<String>,
}

/// The names of the steps' and the runs' groups, unique in this process:
/// `atomos-step-` or `atomos-run-`, the process's ID and a count.
static NAMED: AtomicU64 = AtomicU64::new(0);

/// Held while a build of this process lays its group out
/// ([`Accounting::of_this_process`]).
static LAYING: Mutex<()> = Mutex::new(());

/// Why the processor time the sandbox's runs used is not read, or not all
/// of it ([`Accounting::processor_time`]): the reader's answer, never a
/// failure of the build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessorTimeUnread {
    /// The build may make no group for its runs: its own group is not
    /// delegated to it, or not known.
    #[error("the sandbox's runs have no group of their own: {0}")]
    NoGroups(String),
    /// A run was given no group of its own.
    #[error("a run of the sandbox was given no group of its own: {0}")]
    RunUngrouped(String),
    /// A run's group could not be read.
    #[error("a run's processor time could not be read from its group: {0}")]
    GroupUnread(String),
}

/// The runs of the sandbox under way, each in a group of its own by its
/// helper's id, and what of the ended ones was read.
#[derive(Debug, Default)]
struct Runs {
    /// Each run under way, by its helper's id, in its group.
    under_way: BTreeMap<u32, Group>,
    /// The processor time of the runs that ended, read from their groups
    /// as they were reaped.
    ended: Duration,
    /// Why a run was given no group of its own, the first time one was not.
    ungrouped: Option<String>,
    /// Why an ended run's group could not be read, the first time one
    /// could not.
    unread: Option<String>,
}

/// A name of a group of this process's, unique in it: `prefix`, the
/// process's ID and a count.
fn named(prefix: &str) -> String {
    // Ordering: Relaxed -- a counter that only makes each name its own,
    // publishing no data.
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NAMED.fetch_add(1, Ordering::Relaxed)
    )
}

impl Accounting {
    /// This process's: its steps' programs measured as the sandbox reaps
    /// them, and their memory beneath the group it is in where that group
    /// was delegated to it. Made only with the sandbox that hands over what
    /// each program spent and moves it into its step's group
    /// ([`crate::sandbox::Sandbox::measured`]): one that handed nothing
    /// over would say a step's programs spent nothing.
    #[must_use]
    pub(crate) fn of_this_process() -> Self {
        // One build of the process at a time lays its group out: the
        // machines of one run are made beside each other, and the second
        // finds what the first laid ([`ENGINE`]) rather than half of it.
        let _laying = LAYING.lock().unwrap_or_else(PoisonError::into_inner);
        Self::in_hierarchy(&Hierarchy::system(), std::process::id())
    }

    /// The process `pid`'s, its group as `hierarchy` lists it -- the
    /// system's, or a test's stand-in. A process that laid its group out
    /// for an earlier build is in [`ENGINE`] already: its steps' groups are
    /// beneath the group above it, as they were then.
    #[must_use]
    pub(crate) fn in_hierarchy(hierarchy: &Hierarchy, pid: u32) -> Self {
        let (laid, memory) = match hierarchy.own_group() {
            Ok(own) => match own.path().parent() {
                Some(above) if own.path().ends_with(ENGINE) => (
                    delegated_at(above).map_err(|error| atomos_error::said(&error)),
                    laid_before(&own, above).map_err(|error| atomos_error::said(&error)),
                ),
                _ => (
                    delegated_at(own.path()).map_err(|error| atomos_error::said(&error)),
                    of_its_own(&own, pid)
                        .map(|()| own)
                        .map_err(|error| atomos_error::said(&error)),
                ),
            },
            Err(error) => {
                let why = format!(
                    "the build's control group is not known: {}",
                    atomos_error::said(&error)
                );
                (Err(why.clone()), Err(why))
            }
        };
        Self {
            processor: Ok(()),
            memory,
            laid,
            runs: Mutex::default(),
            current: Mutex::new(None),
            unmeasured: Mutex::new(None),
        }
    }

    /// Measuring nothing but the clock, for the reason given: a build of a
    /// test that measures nothing else, or of a sandbox that hands nothing
    /// over.
    #[must_use]
    pub fn of_the_clock_alone(why: impl Into<String>) -> Self {
        let why = why.into();
        Self {
            processor: Err(why.clone()),
            memory: Err(why.clone()),
            laid: Err(why),
            runs: Mutex::default(),
            current: Mutex::new(None),
            unmeasured: Mutex::new(None),
        }
    }

    /// A step begun, where the run found it is to run: what the programs
    /// the sandbox reaps from now on spent counted to it, and its group
    /// made where the build measures memory, until [`Self::end`]. One step
    /// at a time, as the run takes them.
    pub fn begin(&self) -> Begun<'_> {
        let group = self.memory.as_ref().ok().map(|above| {
            above.made(&named("atomos-step")).map_err(|error| {
                format!(
                    "no group could be made for a step beneath the build's own: {}",
                    atomos_error::said(&error)
                )
            })
        });
        *self.now() = Some(Current {
            group: group.as_ref().and_then(|made| made.as_ref().ok()).cloned(),
            ..Current::default()
        });
        Begun {
            accounting: self,
            group,
        }
    }

    /// The program `pid`, a run's helper, which the sandbox just started
    /// and has not yet told to go on, moved into a group of the run's own,
    /// beneath its step's group where the step has one and beneath the
    /// build's where it may make groups, its processor time read from it
    /// until [`Self::ended`]; where none can be made, moved into its step's
    /// group, where it has one, and why none was made kept for
    /// [`Self::processor_time`]. A step that could move it into neither has
    /// its memory not measured, and said so.
    pub(crate) fn place(&self, pid: u32) {
        let mut now = self.now();
        let step = now.as_ref().and_then(|current| current.group.clone());
        let made = match beneath_for_a_run(step.as_ref(), self.laid.as_ref().ok()) {
            Some(beneath) => run_group(beneath, pid).map_err(|error| atomos_error::said(&error)),
            None => Err(self.laid.as_ref().err().cloned().unwrap_or_default()),
        };
        match made {
            Ok(group) => {
                let displaced = self.runs().under_way.insert(pid, group);
                displaced.into_iter().for_each(taken_away);
            }
            Err(why) => {
                self.runs().ungrouped.get_or_insert(why);
                if let Some(Current {
                    group: Some(group),
                    missed: missed @ None,
                    ..
                }) = now.as_mut()
                    && let Err(error) = group.admit(pid)
                {
                    *missed = Some(format!(
                        "a program could not be moved into its step's group: {}",
                        atomos_error::said(&error)
                    ));
                }
            }
        }
    }

    /// The run whose helper `pid` the sandbox just reaped, ended: its
    /// group's processor time read a last time -- its programs ended -- and
    /// the group taken away, said in the log where the kernel would not let
    /// it go.
    pub(crate) fn ended(&self, pid: u32) {
        let mut runs = self.runs();
        let Some(group) = runs.under_way.remove(&pid) else {
            return;
        };
        match group.processor_time() {
            Ok(used) => runs.ended = runs.ended.saturating_add(used.total()),
            Err(error) => {
                runs.unread
                    .get_or_insert_with(|| atomos_error::said(&error));
            }
        }
        drop(runs);
        taken_away(group);
    }

    /// The processor time the sandbox's programs used since the build
    /// began, read from each run's group of its own: what the runs under
    /// way used so far, read now, and what each ended one used as it was
    /// reaped -- a count that only grows while they work.
    ///
    /// # Errors
    ///
    /// [`ProcessorTimeUnread`]: why the runs' processor time is not read, or not all of
    /// it.
    pub fn processor_time(&self) -> Result<Duration, ProcessorTimeUnread> {
        if let Err(why) = &self.laid
            && self.memory.is_err()
        {
            return Err(ProcessorTimeUnread::NoGroups(why.clone()));
        }
        let runs = self.runs();
        if let Some(why) = &runs.ungrouped {
            return Err(ProcessorTimeUnread::RunUngrouped(why.clone()));
        }
        if let Some(why) = &runs.unread {
            return Err(ProcessorTimeUnread::GroupUnread(why.clone()));
        }
        runs.under_way
            .values()
            .try_fold(runs.ended, |used, group| {
                group
                    .processor_time()
                    .map(|now| used.saturating_add(now.total()))
            })
            .map_err(|error| ProcessorTimeUnread::GroupUnread(atomos_error::said(&error)))
    }

    /// What a program the sandbox ran for the step running now spent, as
    /// the sandbox reaped it, counted to the step.
    pub(crate) fn spent(&self, processor: ProcessorTime) {
        if let Some(current) = self.now().as_mut() {
            current.spent = current.spent.saturating_add(processor.total());
        }
    }

    /// The step `begun` ended: what it cost, its group read, and taken
    /// away as `begun` goes -- the one place a step's group is removed,
    /// however the step ends.
    pub fn end(&self, begun: Begun<'_>) -> Cost {
        let current = self.now().take().unwrap_or_default();
        let peak = match &begun.group {
            Some(Ok(group)) => Some(current.missed.map_or_else(
                || {
                    group
                        .memory_peak()
                        .map_err(|error| atomos_error::said(&Error::Unread(error)))
                },
                Err,
            )),
            Some(Err(why)) => Some(Err(why.clone())),
            None => None,
        };
        let memory_peak_bytes = match peak {
            Some(Ok(peak)) => Some(peak),
            Some(Err(why)) => {
                self.missed(why);
                None
            }
            None => None,
        };
        // Its group taken away here, as the step ends.
        drop(begun);
        Cost {
            processor_microseconds: self.processor.is_ok().then(|| microseconds(current.spent)),
            memory_peak_bytes,
        }
    }

    /// What of the steps could not be measured, and why; none where
    /// everything was: why no step's processor time is measured, where
    /// none is, and why no step's memory is, or the first reason a step
    /// that ran had its memory not measured.
    #[must_use]
    pub fn unmeasured(&self) -> Option<Unmeasured> {
        let processor = self.processor.clone().err();
        let memory = self.memory.as_ref().err().cloned().or_else(|| {
            self.unmeasured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        });
        (processor.is_some() || memory.is_some()).then_some(Unmeasured { processor, memory })
    }

    /// The runs under way, and what of the ended ones was read.
    fn runs(&self) -> std::sync::MutexGuard<'_, Runs> {
        self.runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The step running now.
    fn now(&self) -> std::sync::MutexGuard<'_, Option<Current>> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The first reason a step had its memory not measured kept.
    fn missed(&self, why: String) {
        self.unmeasured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(why);
    }
}

/// The group the steps' groups are made beneath for a build whose process
/// an earlier build moved into [`ENGINE`] beneath `above`: `above`, where
/// the manager delegated it and `own` has `memory.peak`, or why not.
fn laid_before(own: &Group, above: &Path) -> Result<Group, Error> {
    if !delegated(above) {
        return Err(Error::Undelegated {
            at: above.to_path_buf(),
        });
    }
    own.memory_peak().map_err(|source| Error::NotHandedDown {
        at: above.to_path_buf(),
        source,
    })?;
    Ok(Group::at(above))
}

/// Whether the steps' groups beneath `own` -- the group the build, `pid`,
/// is in -- have `memory.peak`, or why not: where `own` is a group of the
/// build's own, delegated to it and holding nothing but it, the build
/// moves itself into [`ENGINE`] beneath it and hands the memory controller
/// down.
fn of_its_own(own: &Group, pid: u32) -> Result<(), Error> {
    let at = || own.path().to_path_buf();
    let unlaid = |source| Error::Unlaid { at: at(), source };
    if !delegated(own.path()) {
        return Err(Error::Undelegated { at: at() });
    }
    if own.processes().map_err(unlaid)? != [pid] {
        return Err(Error::Shared { at: at() });
    }
    if !own.has_controller("memory").map_err(unlaid)? {
        return Err(Error::WithoutMemory { at: at() });
    }
    // One an earlier build of this group laid and left as it ended -- it
    // holds no process -- is taken as it is.
    let engine = match own.made(ENGINE) {
        Err(atomos_syscall_process::control_group::Error::Io { source, .. })
            if source.kind() == std::io::ErrorKind::AlreadyExists =>
        {
            Group::at(own.path().join(ENGINE))
        }
        made => made.map_err(unlaid)?,
    };
    engine.admit(pid).map_err(unlaid)?;
    own.hand_down("memory").map_err(unlaid)
}

/// The group at `path`, where the service manager delegated it to the
/// build, which makes its runs' groups beneath it: or why not.
fn delegated_at(path: &Path) -> Result<Group, Error> {
    if delegated(path) {
        Ok(Group::at(path))
    } else {
        Err(Error::RunsUngrouped {
            at: path.to_path_buf(),
        })
    }
}

/// Where a run's group is made: beneath its step's group, `step`, where the
/// step has one -- the steps' memory measured, the build's group delegated
/// to it and held alone -- and else beneath the build's group, `laid`,
/// where the build may make groups there; or nowhere, where it has
/// neither.
fn beneath_for_a_run<'a>(step: Option<&'a Group>, laid: Option<&'a Group>) -> Option<&'a Group> {
    step.or(laid)
}

/// A group of a run's own beneath `beneath`, its helper `pid` moved into
/// it: or why none, the group made taken away again where the helper
/// could not be moved.
fn run_group(beneath: &Group, pid: u32) -> Result<Group, Error> {
    let group = beneath
        .made(&named("atomos-run"))
        .map_err(Error::RunUngrouped)?;
    match group.admit(pid) {
        Ok(()) => Ok(group),
        Err(error) => {
            taken_away(group);
            Err(Error::RunUnadmitted(error))
        }
    }
}

/// A step's or a run's group taken away: one left behind would stay
/// beneath the build's own until the service manager stops its scope, said
/// in the log where the kernel would not let it go.
fn taken_away(group: Group) {
    if let Err(error) = group.removed() {
        let said = atomos_error::said(&error);
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::STEP_GROUP_LEFT_BEHIND,
            "a group of the build's was left behind: {said}"
        );
    }
}

/// Whether the service manager delegated the group at `path`.
fn delegated(path: &Path) -> bool {
    atomos_syscall::fs::getxattr(path, DELEGATED).is_ok_and(|value| value == b"1")
}

/// The least time the steps of a build could take, by how long each took
/// and what each cost (primitivesplan §4.5): the longer of the time its
/// longest chain takes one step after another -- every step, as each is
/// built on the one before it (the plan is linear, §14) -- and the
/// processor time its programs spent, spread over every processor of the
/// machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The steps' longest chain on the clock: all of them, one after
    /// another.
    pub critical_path: Duration,
    /// What the programs of the steps that ran spent of the processor;
    /// none where one of them was not measured.
    pub processor: Option<Duration>,
    /// The most memory the programs of a step held at once, of every step
    /// that ran; none where one of them was not measured.
    pub memory_peak: Option<u64>,
    /// The processors the steps had.
    pub processors: std::num::NonZeroUsize,
}

impl Bound {
    /// The bound of `steps`, each with how long it took -- the time its
    /// line said, as the record's `durations` keep it -- and what it cost,
    /// none for a step from the cache, on a machine of `processors`.
    #[must_use]
    pub fn of(steps: &[(Duration, Option<Cost>)], processors: std::num::NonZeroUsize) -> Self {
        let ran = || steps.iter().filter_map(|(_, cost)| cost.as_ref());
        Self {
            critical_path: steps.iter().map(|(took, _)| *took).sum(),
            processor: ran()
                .map(|cost| cost.processor_microseconds.map(Duration::from_micros))
                .sum(),
            memory_peak: ran()
                .map(|cost| cost.memory_peak_bytes)
                .try_fold(0, |most, peak| peak.map(|peak| most.max(peak))),
            processors,
        }
    }

    /// The processor time spread over the processors: what the steps' work
    /// takes at least where every processor does a share of it; none where
    /// the processor time is not known.
    #[must_use]
    pub fn spread(&self) -> Option<Duration> {
        let processors = u32::try_from(self.processors.get()).unwrap_or(u32::MAX);
        self.processor.map(|processor| processor / processors)
    }

    /// The bound itself: the critical path, or the spread where that is
    /// longer; the critical path alone where the processor time is not
    /// known.
    #[must_use]
    pub fn least(&self) -> Duration {
        self.critical_path.max(self.spread().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    //! The accounting of steps: the processor time the sandbox hands over,
    //! wherever the build runs; the memory only in a group delegated to the
    //! build, and why not where not, on stand-in hierarchies laid as the
    //! kernel lays one; a program's processor time as the kernel reaps it;
    //! and the bound by its definition. A whole build's steps are
    //! `tests/offline.rs`'s.

    use std::io::Write as _;
    use std::num::NonZeroUsize;
    use std::process::Stdio;
    use std::time::Duration;

    use atomos_syscall_process::control_group::{Group, Hierarchy, cpu_stat};
    use atomos_syscall_process::process::ProcessorTime;
    use proptest::prelude::*;

    use super::{Accounting, Bound, Cost, ENGINE, Unmeasured};

    /// A stand-in hierarchy whose `/proc/self/cgroup` names `own`, which
    /// holds the process 41 alone, its files laid as the kernel lays a
    /// group's.
    fn stand_in() -> (tempfile::TempDir, Hierarchy, Group) {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = Hierarchy {
            mount: root.path().join("groups"),
            processes: root.path().join("processes"),
        };
        std::fs::create_dir_all(hierarchy.processes.join("self")).expect("made");
        std::fs::write(hierarchy.processes.join("self/cgroup"), "0::/own\n").expect("written");
        let own = Group::at(hierarchy.mount.join("own"));
        std::fs::create_dir_all(own.path()).expect("made");
        std::fs::write(own.path().join("cgroup.procs"), "41\n").expect("laid");
        std::fs::write(own.path().join("cgroup.controllers"), "cpu memory pids\n").expect("laid");
        std::fs::write(own.path().join("cgroup.subtree_control"), "").expect("laid");
        (root, hierarchy, own)
    }

    /// `group` marked as the service manager marks a group it delegated.
    fn delegated(group: &Group) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test marks the group it laid as the service manager marks a delegated one"
        )]
        atomos_syscall::fs::setxattr(group.path(), super::DELEGATED, b"1")
            .expect("the test's directory keeps a user's attributes");
    }

    /// The groups beneath `own` but [`ENGINE`]: the steps'.
    fn steps_s(own: &Group) -> Vec<Group> {
        std::fs::read_dir(own.path())
            .expect("read")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.is_dir() && !path.ends_with(ENGINE))
            .map(Group::at)
            .collect()
    }

    /// What a program spent, as the kernel says it: `user` and `system`
    /// microseconds.
    fn spending(user: u32, system: u32) -> ProcessorTime {
        cpu_stat::read(&format!("user_usec {user}\nsystem_usec {system}\n")).expect("read")
    }

    /// Verifies: REQ-BUILD-18. Technique: partition. Oracle: specification
    /// (a step's processor time is what the sandbox reaped of its programs,
    /// wherever the build runs -- no group needed -- nothing for a step
    /// that ran none, nothing of what was reaped outside a step; a build
    /// that measures the clock alone says why).
    #[test]
    fn a_step_s_processor_time_is_what_its_programs_were_reaped_with_wherever_the_build_runs() {
        let (_root, hierarchy, own) = stand_in();
        std::fs::remove_file(hierarchy.processes.join("self/cgroup")).expect("removed");
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        accounting.spent(spending(7, 7));
        let begun = accounting.begin();
        accounting.place(4242);
        accounting.spent(spending(2_000, 1_000));
        accounting.spent(spending(400, 100));
        let cost = accounting.end(begun);
        assert_eq!(
            (cost.processor_microseconds, cost.memory_peak_bytes),
            (Some(3_500), None),
            "the two programs of the step, and nothing reaped before it"
        );
        assert!(steps_s(&own).is_empty(), "no group made");
        let begun = accounting.begin();
        assert_eq!(
            accounting.end(begun).processor_microseconds,
            Some(0),
            "a step that ran no program spent nothing"
        );
        let Some(Unmeasured {
            processor: None,
            memory: Some(memory),
        }) = accounting.unmeasured()
        else {
            panic!("the memory's reason: {:?}", accounting.unmeasured());
        };
        assert!(
            memory.starts_with("the build's control group is not known: "),
            "{memory}"
        );
        let told = Accounting::of_the_clock_alone("a test's build measures the clock alone");
        let begun = told.begin();
        told.spent(spending(2_000, 1_000));
        assert_eq!(told.end(begun).processor_microseconds, None);
        assert_eq!(
            told.unmeasured(),
            Some(Unmeasured {
                processor: Some("a test's build measures the clock alone".to_owned()),
                memory: Some("a test's build measures the clock alone".to_owned()),
            })
        );
    }

    /// Verifies: REQ-BUILD-18. Technique: partition. Oracle: specification
    /// (groups are made only in a group the service manager delegated to
    /// the build and that holds the build alone, given the memory
    /// controller; never beneath one it did not delegate; why not is
    /// said).
    #[test]
    fn groups_are_made_only_where_the_build_s_group_was_delegated_to_it_and_why_not_is_said() {
        let memory = |hierarchy: &Hierarchy| {
            Accounting::in_hierarchy(hierarchy, 41)
                .unmeasured()
                .and_then(|unmeasured| unmeasured.memory)
                .unwrap_or_default()
        };
        let (_root, hierarchy, own) = stand_in();
        assert!(
            memory(&hierarchy).contains("is not delegated to it: run it in a scope of its own"),
            "{}",
            memory(&hierarchy)
        );
        let undelegated = Accounting::in_hierarchy(&hierarchy, 41);
        let cost = undelegated.end(undelegated.begin());
        assert_eq!(cost.memory_peak_bytes, None);
        assert_eq!(
            std::fs::read_dir(own.path()).expect("read").count(),
            3,
            "nothing made beneath a group the manager did not delegate: its three files"
        );
        delegated(&own);
        std::fs::write(own.path().join("cgroup.procs"), "41\n42\n").expect("laid");
        assert!(memory(&hierarchy).contains("holds other processes than the build"));
        std::fs::write(own.path().join("cgroup.procs"), "x\n").expect("laid");
        assert!(memory(&hierarchy).contains("could not lay its control group"));
        std::fs::write(own.path().join("cgroup.procs"), "41\n").expect("laid");
        std::fs::write(own.path().join("cgroup.controllers"), "cpu pids\n").expect("laid");
        assert!(memory(&hierarchy).contains("is not given the memory controller"));
        std::fs::remove_file(own.path().join("cgroup.controllers")).expect("removed");
        assert!(memory(&hierarchy).contains("could not lay its control group"));
        std::fs::write(own.path().join("cgroup.controllers"), "cpu memory\n").expect("laid");
        // The group the build moves itself into, made where the stand-in
        // has no kernel to give it its list of processes: the move
        // refused, nothing written where the kernel laid nothing.
        assert!(memory(&hierarchy).contains("could not lay its control group"));
        assert!(!own.path().join(ENGINE).join("cgroup.procs").exists());
        // Its list, as the kernel lays it; the group an earlier build left
        // is taken as it is.
        std::fs::write(own.path().join(ENGINE).join("cgroup.procs"), "").expect("laid");
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        assert_eq!(accounting.unmeasured(), None, "everything measured");
        assert_eq!(
            std::fs::read_to_string(own.path().join(ENGINE).join("cgroup.procs")).expect("read"),
            "41",
            "the build moved itself beneath its group"
        );
        assert_eq!(
            std::fs::read_to_string(own.path().join("cgroup.subtree_control")).expect("read"),
            "+memory",
            "and handed the memory controller down to its steps"
        );
        // A second build of the same process, its group laid out by the
        // first: the steps' groups beneath the same group as before, where
        // the manager delegated it.
        std::fs::write(
            hierarchy.processes.join("self/cgroup"),
            "0::/own/atomos-engine\n",
        )
        .expect("written");
        let again = Accounting::in_hierarchy(&hierarchy, 41);
        assert!(
            again
                .unmeasured()
                .and_then(|unmeasured| unmeasured.memory)
                .is_some_and(|why| why.contains("hands no memory controller down")),
            "the stand-in's group has no memory.peak"
        );
        std::fs::write(own.path().join(ENGINE).join("memory.peak"), "0\n").expect("laid");
        let again = Accounting::in_hierarchy(&hierarchy, 41);
        assert_eq!(again.unmeasured(), None, "everything measured, again");
        let begun = again.begin();
        let [step] = steps_s(&own).try_into().expect("one step's group");
        assert_eq!(step.path().parent(), Some(own.path()));
        // Its files as the kernel lays them, and what its programs held.
        std::fs::write(step.path().join("cgroup.procs"), "").expect("laid");
        std::fs::write(step.path().join("memory.peak"), "8192\n").expect("laid");
        // The run's group is made beneath the step's; the stand-in lays no
        // `cgroup.procs` in it, so it cannot take the program and is taken
        // away again, and the program is moved into its step's group itself
        // (the run's group taking it is the sandbox's tests', on the
        // kernel's groups).
        again.place(4242);
        assert_eq!(
            std::fs::read_to_string(step.path().join("cgroup.procs")).expect("read"),
            "4242",
            "the program is moved into its step's group"
        );
        assert_eq!(steps_s(&step), Vec::new(), "the run's group taken away");
        assert_eq!(again.end(begun).memory_peak_bytes, Some(8192));
        for file in ["cgroup.procs", "memory.peak"] {
            std::fs::remove_file(step.path().join(file)).expect("removed");
        }
        step.removed()
            .expect("left behind, as the stand-in's files held it");

        // Beneath a group the manager did not delegate, laid out as an
        // earlier build would have: nothing made.
        let (_root, hierarchy, own) = stand_in();
        std::fs::create_dir(own.path().join(ENGINE)).expect("made");
        std::fs::write(own.path().join(ENGINE).join("memory.peak"), "0\n").expect("laid");
        std::fs::write(
            hierarchy.processes.join("self/cgroup"),
            "0::/own/atomos-engine\n",
        )
        .expect("written");
        let beneath = Accounting::in_hierarchy(&hierarchy, 41);
        assert!(
            memory(&hierarchy).contains("is not delegated to it"),
            "{}",
            memory(&hierarchy)
        );
        drop(beneath.begin());
        assert!(steps_s(&own).is_empty(), "nothing made");
    }

    /// Verifies: REQ-BUILD-798. Technique: partition. Oracle: specification
    /// (a run is given a group of its own only where the service manager
    /// delegated the build's group, whether the build holds it alone or
    /// not; where its group cannot take its helper, the group is taken away
    /// again and the reader answers why; nothing is made elsewhere, and the
    /// reader answers why). A group
    /// the kernel lays, which takes the helper, is the sandbox's tests'.
    #[test]
    fn a_run_s_group_is_made_only_where_the_build_may_make_groups_and_none_is_left_behind() {
        let entries = |group: &Group| std::fs::read_dir(group.path()).expect("read").count();
        let (_root, hierarchy, own) = stand_in();
        let undelegated = Accounting::in_hierarchy(&hierarchy, 41);
        assert!(
            undelegated.laid.as_ref().is_err_and(|why| why.contains(
                "is not delegated to it, so its sandbox's runs are given no group of their own and \
                 their processor time is not read from one"
            )),
            "{:?}",
            undelegated.laid
        );
        undelegated.place(4242);
        assert_eq!(entries(&own), 3, "nothing made: its three files");
        assert_eq!(
            undelegated.processor_time(),
            Err(super::ProcessorTimeUnread::NoGroups(
                undelegated.laid.clone().unwrap_err()
            ))
        );
        undelegated.ended(4242);
        // Delegated, and shared: its memory not measured, its runs' groups
        // still to be made.
        delegated(&own);
        std::fs::write(own.path().join("cgroup.procs"), "41\n42\n").expect("laid");
        let shared = Accounting::in_hierarchy(&hierarchy, 41);
        assert!(
            shared
                .unmeasured()
                .and_then(|unmeasured| unmeasured.memory)
                .is_some_and(|why| why.contains("holds other processes than the build"))
        );
        // The stand-in lays no `cgroup.procs` in the group made: the helper
        // is not moved, and the group goes again.
        shared.place(4242);
        assert_eq!(
            entries(&own),
            3,
            "the group that could not take it taken away"
        );
        assert!(
            shared.processor_time().is_err_and(|why| matches!(
                why,
                super::ProcessorTimeUnread::RunUngrouped(_)
            ) && why
                .to_string()
                .contains("could not be moved")),
            "{:?}",
            shared.processor_time()
        );
        shared.ended(4242);
        // Beneath a file, no group is made at all.
        std::fs::remove_dir_all(own.path()).expect("removed");
        std::fs::write(own.path(), "").expect("laid");
        shared.place(4243);
        assert!(shared.processor_time().is_err());
    }

    /// Verifies: REQ-BUILD-798. Technique: state-transition. Oracle:
    /// specification (a run's processor time is its group's `cpu.stat`
    /// while it runs, and what it said last as the run was reaped once it
    /// ended: a count that only grows).
    #[test]
    fn a_run_s_processor_time_is_read_from_its_group_while_it_runs_and_kept_as_it_ends() {
        let (_root, hierarchy, own) = stand_in();
        delegated(&own);
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        assert_eq!(
            accounting.processor_time(),
            Ok(Duration::ZERO),
            "no run yet"
        );
        // A run's group as the kernel lays one that took its helper.
        let run = Group::at(own.path().join("atomos-run-1-0"));
        std::fs::create_dir(run.path()).expect("made");
        std::fs::write(
            run.path().join("cpu.stat"),
            "user_usec 3000\nsystem_usec 1000\n",
        )
        .expect("laid");
        accounting.runs().under_way.insert(4242, run.clone());
        assert_eq!(accounting.processor_time(), Ok(Duration::from_millis(4)));
        std::fs::write(
            run.path().join("cpu.stat"),
            "user_usec 5000\nsystem_usec 1000\n",
        )
        .expect("laid");
        assert_eq!(accounting.processor_time(), Ok(Duration::from_millis(6)));
        // Reaped: read a last time and let go of, the stand-in's directory,
        // which holds a file, left behind as no group of the kernel's is.
        accounting.ended(4242);
        std::fs::write(
            run.path().join("cpu.stat"),
            "user_usec 9000\nsystem_usec 1000\n",
        )
        .expect("laid");
        assert_eq!(
            accounting.processor_time(),
            Ok(Duration::from_millis(6)),
            "what it used as it ended"
        );
        // A group the kernel's reader refuses: why, never a count.
        let unread = Group::at(own.path().join("atomos-run-1-1"));
        std::fs::create_dir(unread.path()).expect("made");
        accounting.runs().under_way.insert(4243, unread);
        assert!(
            accounting
                .processor_time()
                .is_err_and(|why| matches!(why, super::ProcessorTimeUnread::GroupUnread(_))),
            "{:?}",
            accounting.processor_time()
        );
    }

    /// Verifies: REQ-BUILD-798. Technique: decision table. Oracle:
    /// specification (a run's group beneath its step's where the step has
    /// one, whatever the build's own; beneath the build's where the step
    /// has none and the build may make groups; nowhere where neither).
    #[test]
    fn a_run_s_group_is_made_beneath_its_step_s_where_the_step_has_one() {
        let (step, build) = (Group::at("/own/step"), Group::at("/own"));
        let beneath = super::beneath_for_a_run;
        assert_eq!(beneath(Some(&step), Some(&build)), Some(&step));
        assert_eq!(beneath(Some(&step), None), Some(&step));
        assert_eq!(beneath(None, Some(&build)), Some(&build));
        assert_eq!(beneath(None, None), None);
    }

    /// Verifies: REQ-BUILD-18. Technique: fault-injection. Oracle:
    /// specification (a step whose program was not moved, whose group was
    /// not made or not read, has its memory not measured, the first reason
    /// said; its processor time stands; a group is taken away whether the
    /// step ended or its run was left by a panic).
    #[test]
    fn a_step_whose_group_fails_has_no_memory_and_says_why_and_its_group_goes_however_it_ends() {
        let (_root, hierarchy, own) = stand_in();
        delegated(&own);
        std::fs::create_dir(own.path().join(ENGINE)).expect("made");
        std::fs::write(own.path().join(ENGINE).join("cgroup.procs"), "").expect("laid");
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        assert_eq!(accounting.unmeasured(), None);
        let first_reason = |accounting: &Accounting| {
            accounting
                .unmeasured()
                .and_then(|unmeasured| unmeasured.memory)
                .expect("said")
        };

        // A program that could not be moved: the kernel made no list.
        let begun = accounting.begin();
        accounting.place(4242);
        accounting.place(4243);
        accounting.spent(spending(10, 0));
        let cost = accounting.end(begun);
        assert_eq!(
            (cost.processor_microseconds, cost.memory_peak_bytes),
            (Some(10), None)
        );
        assert!(steps_s(&own).is_empty(), "the step's group is taken away");
        let why = first_reason(&accounting);
        assert!(
            why.starts_with("a program could not be moved into its step's group: "),
            "{why}"
        );

        // A group whose peak cannot be read: the first reason stays.
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        let begun = accounting.begin();
        assert_eq!(accounting.end(begun).memory_peak_bytes, None);
        let why = first_reason(&accounting);
        assert!(
            why.starts_with("the step's group could not be read: "),
            "{why}"
        );

        // A step whose run is left by a panic: its group goes as it is
        // dropped; one the kernel would not let go is left, said in the log.
        let begun = accounting.begin();
        let [step] = steps_s(&own).try_into().expect("one step's group");
        drop(begun);
        assert!(!step.path().exists(), "taken away as it was dropped");
        let begun = accounting.begin();
        let [step] = steps_s(&own).try_into().expect("one step's group");
        std::fs::write(step.path().join("memory.peak"), "1\n").expect("laid");
        drop(begun);
        assert!(step.path().exists(), "held by the stand-in's file");
        std::fs::remove_file(step.path().join("memory.peak")).expect("removed");
        step.removed().expect("removed");
        accounting.spent(spending(5, 5));
        assert_eq!(
            accounting.end(accounting.begin()).processor_microseconds,
            Some(0),
            "a dropped step's spending is no later step's"
        );

        // A group that could not be made, beneath a file.
        std::fs::remove_dir_all(own.path()).expect("removed");
        std::fs::write(own.path(), "").expect("laid");
        let begun = accounting.begin();
        accounting.place(4242);
        accounting.spent(spending(1, 1));
        let cost = accounting.end(begun);
        assert_eq!(
            (cost.processor_microseconds, cost.memory_peak_bytes),
            (Some(2), None)
        );
        let accounting = Accounting::in_hierarchy(&hierarchy, 41);
        let cost = accounting.end(accounting.begin());
        assert_eq!(cost.memory_peak_bytes, None);
        let why = first_reason(&accounting);
        assert!(why.contains("the build's control group"), "{why}");
    }

    /// Verifies: REQ-BUILD-18. Technique: state-transition. Oracle:
    /// specification, observation -- the kernel's account of a reaped
    /// child (wait4(2)): what a program spent, handed over as it is
    /// reaped, is its step's, in any group, a session's scope included.
    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "reaped by wait4, whose account of the child is the claim's oracle, rather than the standard library's wait"
    )]
    fn a_step_s_program_is_counted_as_the_kernel_reaps_it() {
        let accounting = Accounting::of_this_process();
        let begun = accounting.begin();
        // A program that does its work on what it is given: the digest of
        // 64 MiB.
        let mut child = atomos_testkit::run::command("sha256sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("started");
        let mut input = child.stdin.take().expect("its input");
        let mebibyte = vec![0; 1 << 20];
        for _ in 0..64 {
            input.write_all(&mebibyte).expect("given its work");
        }
        drop(input);
        assert_eq!(
            atomos_testkit::processes::ended_within(
                child.id(),
                atomos_testkit::timeout::Timeout::Start.duration()
            ),
            Ok(true),
            "the program ended by its deadline"
        );
        let pid = atomos_syscall_process::process::Pid::from_child(child.id()).expect("an ID");
        let reaped = atomos_syscall_process::process::wait4(pid).expect("reaped");
        assert_eq!(reaped.status, 0, "it succeeded");
        accounting.spent(reaped.processor);
        let cost = accounting.end(begun);
        assert!(
            cost.processor_microseconds.is_some_and(|spent| spent > 0),
            "the step's program spent: {cost:?}, {:?}",
            accounting.unmeasured()
        );
    }

    /// Verifies: REQ-BUILD-19. Technique: partition. Oracle: specification
    /// (primitivesplan §4.5: the greater of the critical path and the
    /// processor time over the processors).
    #[test]
    fn the_bound_is_the_critical_path_or_the_processor_time_spread_whichever_is_longer() {
        let ran = |took: u64, processor: Option<u64>, memory: Option<u64>| {
            (
                Duration::from_micros(took),
                Some(Cost {
                    processor_microseconds: processor,
                    memory_peak_bytes: memory,
                }),
            )
        };
        let cached = |took: u64| (Duration::from_micros(took), None);
        let four = NonZeroUsize::new(4).expect("four");
        let steps = [
            cached(2_000),
            ran(10_000, Some(80_000), Some(64)),
            ran(30_000, Some(4_000), Some(16)),
        ];
        let bound = Bound::of(&steps, four);
        let micros = |duration: Duration| duration.as_micros();
        assert_eq!(micros(bound.critical_path), 42_000);
        assert_eq!(bound.processor.map(micros), Some(84_000));
        assert_eq!(bound.spread().map(micros), Some(21_000));
        assert_eq!((bound.memory_peak, bound.processors), (Some(64), four));
        assert_eq!(micros(bound.least()), 42_000);
        let one = NonZeroUsize::MIN;
        assert_eq!(micros(Bound::of(&steps, one).least()), 84_000);
        let unmeasured = [steps[1], ran(1_000, None, None)];
        let bound = Bound::of(&unmeasured, one);
        assert_eq!((bound.processor, bound.memory_peak), (None, None));
        assert_eq!(micros(bound.least()), 11_000);
        assert_eq!(
            Bound::of(&[], one).least(),
            Duration::ZERO,
            "no step, no time"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUILD-19. Technique: property. Oracle:
        /// specification (the bound is no less than either of its two
        /// terms, and is one of them).
        #[test]
        fn the_bound_is_no_less_than_either_term_and_is_one_of_them(
            steps in proptest::collection::vec(
                (0u64..1 << 40, proptest::option::of(0u64..1 << 44), any::<bool>()),
                0..40,
            ),
            processors in 1usize..512,
        ) {
            let costs: Vec<(Duration, Option<Cost>)> = steps
                .into_iter()
                .map(|(took, processor, ran)| (Duration::from_micros(took), ran.then_some(Cost {
                    processor_microseconds: processor,
                    memory_peak_bytes: None,
                })))
                .collect();
            let processors = NonZeroUsize::new(processors).expect("positive");
            let bound = Bound::of(&costs, processors);
            let spread = bound.processor.map_or(Duration::ZERO, |processor| {
                processor / u32::try_from(processors.get()).expect("small")
            });
            prop_assert_eq!(bound.spread().unwrap_or_default(), spread);
            prop_assert!(bound.least() >= bound.critical_path);
            prop_assert!(bound.least() >= spread);
            prop_assert!(bound.least() == bound.critical_path || bound.least() == spread);
            let measured = costs.iter().all(|(_, cost)| cost.is_none_or(|cost| cost.processor_microseconds.is_some()));
            prop_assert_eq!(bound.processor.is_some(), measured);
            // The steps' processor time together is the sum of their
            // records, every one that ran.
            let summed: u64 = costs
                .iter()
                .filter_map(|(_, cost)| cost.and_then(|cost| cost.processor_microseconds))
                .sum();
            if let Some(processor) = bound.processor {
                prop_assert_eq!(processor.as_micros(), u128::from(summed));
            }
        }
    }
}
