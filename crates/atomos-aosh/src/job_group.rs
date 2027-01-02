// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/job_group.rs`; the crates it uses named as atomos
//! names them, a group's fields read through its methods, a poisoned list of
//! job IDs read as it stands, and its documentation and tests by atomos's
//! rules.
//!
//! What the jobs of one command line share: the job ID `jobs` prints, the
//! process group and terminal modes of job control, whether the group is in
//! the foreground, and the signal that cancels it.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use nix::sys::termios::Termios;

use crate::global_safety::RelaxedAtomicBool;
use crate::prelude::*;
use crate::proc::{JobGroupRef, Pid};
use crate::signal::RawSignal;

/// A job ID, corresponding to what is printed by `jobs`. 1 is the first valid job ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct JobId(NonZeroU32);

/// A job ID or none: "simple block" groups such as a function call take none, and a job's
/// summary (`fish_job_summary`) and the event of its caller's exit are given none as -1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaybeJobId(pub Option<JobId>);

impl std::ops::Deref for MaybeJobId {
    type Target = Option<JobId>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl MaybeJobId {
    /// The job ID as the language prints it: its number, or -1 where there is none.
    #[must_use]
    pub fn as_num(self) -> i64 {
        self.0.map_or(-1, |j| i64::from(u32::from(j.0)))
    }
}

impl std::fmt::Display for MaybeJobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_num().fmt(f)
    }
}

impl ToWString for MaybeJobId {
    fn to_wstring(&self) -> WString {
        self.as_num().to_wstring()
    }
}

impl<'a> atomos_aosh_printf::ToArg<'a> for MaybeJobId {
    fn to_arg(self) -> atomos_aosh_printf::Arg<'a> {
        self.as_num().to_arg()
    }
}

/// `JobGroup` is conceptually similar to the idea of a process group. It represents data which
/// is shared among all of the "subjobs" that may be spawned by a single job.
/// For example, two fish functions in a pipeline may themselves spawn multiple jobs, but all will
/// share the same job group.
/// There is also a notion of a "internal" job group. Internal groups are used when executing a
/// foreground function or block with no pipeline. These are not jobs as the user understands them -
/// they do not consume a job ID, they do not show up in job lists, and they do not have a pgid
/// because they contain no external procs. Note that `JobGroup` is intended to eventually be
/// shared between threads, and so must be thread safe.
#[derive(Debug)]
pub struct JobGroup {
    /// If set, the saved terminal modes of this job. This needs to be saved so that we can restore
    /// the terminal to the same state when resuming a stopped job.
    tmodes: Mutex<Option<Termios>>,
    /// Whether job control is enabled in this `JobGroup` or not.
    ///
    /// If this is set, then the first process in the root job must be external, as it will become
    /// the process group leader.
    job_control: bool,
    /// Whether we should `tcsetpgrp()` the job when it runs in the foreground. Should be checked
    /// via [`Self::wants_terminal()`] only.
    wants_term: bool,
    /// Whether we are in the foreground, meaning the user is waiting for this job to complete.
    is_foreground: RelaxedAtomicBool,
    /// The pgid leading our group. This is only ever set if [`job_control`](Self::job_control) is
    /// true. We ensure the value (when set) is always non-negative and non-zero.
    pgid: OnceLock<Pid>,
    /// The original command which produced this job tree.
    command: WString,
    /// Our job ID, if any. `None` here should evaluate to `-1` for ffi purposes.
    /// "Simple block" groups like function calls do not have a job ID.
    job_id: MaybeJobId,
    /// The signal causing the group to cancel or `0` if none.
    /// Not using an `Option<Signal>` to be able to atomically load/store to this field.
    signal: AtomicI32,
}

impl JobGroup {
    /// Whether this job wants job control.
    #[must_use]
    pub fn wants_job_control(&self) -> bool {
        self.job_control
    }

    /// If this job should own the terminal when it runs. True only if both `wants_term` and
    /// [`Self::is_foreground`] are true.
    #[must_use]
    pub fn wants_terminal(&self) -> bool {
        self.wants_term && self.is_foreground()
    }

    /// Whether we are the currently the foreground group. Should never be true for more than one
    /// `JobGroup` at any given moment.
    #[must_use]
    pub fn is_foreground(&self) -> bool {
        self.is_foreground.load()
    }

    /// Mark whether we are in the foreground.
    pub fn set_is_foreground(&self, in_foreground: bool) {
        self.is_foreground.store(in_foreground);
    }

    /// The terminal modes the group's job last left the terminal in, kept while it is stopped so
    /// that the terminal is set to them again when the job is resumed.
    #[must_use]
    pub fn tmodes(&self) -> &Mutex<Option<Termios>> {
        &self.tmodes
    }

    /// The command line that made the group's jobs, as `jobs` and the messages of job control
    /// print it.
    #[must_use]
    pub fn command(&self) -> &wstr {
        &self.command
    }

    /// The group's job ID, none for a "simple block" group such as a function call.
    #[must_use]
    pub fn job_id(&self) -> MaybeJobId {
        self.job_id
    }

    /// Returns whether we have valid job ID. "Simple block" groups like function calls do not.
    #[must_use]
    pub fn has_job_id(&self) -> bool {
        self.job_id.is_some()
    }

    /// Gets the cancellation signal, if any.
    #[must_use]
    pub fn get_cancel_signal(&self) -> Option<RawSignal> {
        match self.signal.load(Ordering::Relaxed) {
            0 => None,
            s => Some(RawSignal::new(s)),
        }
    }

    /// Mark that a process in this group got a signal and should cancel.
    pub fn cancel_with_signal(&self, signal: RawSignal) {
        // We only assign the signal if one hasn't yet been assigned. This means the first signal to
        // register wins over any that come later; a later one is dropped on purpose.
        _ = self
            .signal
            .compare_exchange(0, signal.code(), Ordering::Relaxed, Ordering::Relaxed);
    }

    /// Set the pgid for this job group, latching it to this value. This should only be called if
    /// job control is active for this group. The pgid should not already have been set, and should
    /// be different from fish's pgid. Of course this does not keep the pgid alive by itself.
    ///
    /// Note we need not be concerned about thread safety. Job groups are intended to be shared
    /// across threads, but any pgid should always have been set beforehand, since it's set
    /// immediately after the first process launches.
    ///
    /// # Panics
    ///
    /// Where the group does not want job control, whose processes stay in the Shell's process
    /// group, or where its process group is set already: it is set once, when its first process
    /// starts.
    pub fn set_pgid(&self, pgid: Pid) {
        assert!(
            self.wants_job_control(),
            "a process group is set only for a group that wants job control"
        );
        let first = self.pgid.set(pgid).is_ok();
        assert!(
            first,
            "a job group's process group is set once, when its first process starts"
        );
    }

    /// Returns the value of [`JobGroup::pgid`]. This is never fish's own pgid!
    #[must_use]
    pub fn pgid(&self) -> Option<Pid> {
        self.pgid.get().copied()
    }
}

/// Basic thread-safe sorted vector of job ids currently in use.
///
/// In the C++ codebase, this is deliberately leaked to avoid destructor ordering issues - see
/// fish-shell issue 6539. Rust automatically "leaks" all `static` variables (does not call their
/// `Drop` impls) because of the inherent difficulty in doing that correctly (i.e. what we ran
/// into).
static CONSUMED_JOB_IDS: Mutex<Vec<JobId>> = Mutex::new(Vec::new());

/// The job IDs in use, read as they stand where a thread panicked holding them: every change of
/// the list is one push or one removal, so a panic leaves it whole.
fn consumed_job_ids() -> MutexGuard<'static, Vec<JobId>> {
    CONSUMED_JOB_IDS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

impl JobId {
    /// No job ID: what a "simple block" group, such as a function call, has.
    pub const NONE: MaybeJobId = MaybeJobId(None);

    /// The job ID of the number `jobs` prints.
    #[must_use]
    pub fn new(value: NonZeroU32) -> Self {
        JobId(value)
    }

    /// Return a `JobId` that is greater than all extant job ids stored in [`CONSUMED_JOB_IDS`].
    /// The `JobId` should be freed with [`JobId::release()`] when it is no longer in use.
    fn acquire() -> JobId {
        let mut consumed_job_ids = consumed_job_ids();

        // The new job ID should be greater than the largest currently used id (fish-shell issue
        // 6053). The job ids in CONSUMED_JOB_IDS are sorted in ascending order, so we just have
        // to check the last.
        let job_id = consumed_job_ids
            .last()
            .map_or(JobId(NonZeroU32::MIN), |last| last.next());
        consumed_job_ids.push(job_id);
        job_id
    }

    /// Remove the provided `JobId` from [`CONSUMED_JOB_IDS`].
    fn release(id: JobId) {
        let mut consumed_job_ids = consumed_job_ids();

        let Ok(pos) = consumed_job_ids.binary_search(&id) else {
            panic!("a job ID is released once, by the group that acquired it");
        };
        consumed_job_ids.remove(pos);
    }

    /// Increments the internal id and returns it wrapped in a new `JobId`.
    fn next(self) -> JobId {
        let Some(next) = self.0.checked_add(1) else {
            panic!("job IDs are counted up from the largest in use, which stays below 2^32");
        };
        JobId(next)
    }
}

impl JobGroup {
    /// A group of the command `command`, with its job ID, wanting job control or not and, under
    /// job control, wanting the terminal or not.
    fn new(command: WString, id: MaybeJobId, job_control: bool, wants_term: bool) -> Self {
        // We *can* have a job ID without job control, but not the reverse.
        if job_control {
            assert!(id.is_some(), "a group under job control has a job ID");
        }
        if wants_term {
            assert!(
                job_control,
                "a group takes the terminal only under job control"
            );
        }

        Self {
            job_id: id,
            job_control,
            wants_term,
            command,
            tmodes: Mutex::default(),
            signal: 0.into(),
            is_foreground: RelaxedAtomicBool::new(false),
            pgid: OnceLock::new(),
        }
    }

    /// Return a new `JobGroup` with the provided `command`. The `JobGroup` is only assigned a
    /// `JobId` if `wants_job_id` is true and is created with job control disabled and
    /// [`JobGroup::wants_term`] set to false.
    #[must_use]
    pub fn create(command: WString, wants_job_id: bool) -> JobGroupRef {
        Arc::new(JobGroup::new(
            command,
            if wants_job_id {
                MaybeJobId(Some(JobId::acquire()))
            } else {
                JobId::NONE
            },
            false, /* job_control */
            false, /* wants_term */
        ))
    }

    /// Return a new `JobGroup` with the provided `command` with job control enabled. A [`JobId`] is
    /// automatically acquired and assigned. If `wants_term` is true then [`JobGroup::wants_term`]
    /// is also set to `true` accordingly.
    #[must_use]
    pub fn create_with_job_control(command: WString, wants_term: bool) -> JobGroupRef {
        Arc::new(JobGroup::new(
            command,
            MaybeJobId(Some(JobId::acquire())),
            true, /* job_control */
            wants_term,
        ))
    }
}

impl Drop for JobGroup {
    fn drop(&mut self) {
        if let Some(job_id) = *self.job_id {
            JobId::release(job_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::{JobGroup, JobId, MaybeJobId, consumed_job_ids};
    use crate::prelude::*;
    use crate::proc::Pid;
    use crate::signal::RawSignal;

    /// Verifies: REQ-SHELL-442. Technique: state-transition. Oracle: fish-shell issue 6053 (a
    /// new job ID is greater than every ID in use).
    ///
    /// A new group's job ID is above every ID in use, and an ID a dropped group held is free
    /// again.
    #[test]
    fn a_new_job_id_is_above_every_id_in_use_and_a_dropped_group_frees_its_own() {
        let first = JobGroup::create(L!("first").to_owned(), true);
        let second = JobGroup::create(L!("second").to_owned(), true);
        let first_id = first.job_id().unwrap();
        let second_id = second.job_id().unwrap();
        assert!(second_id > first_id);

        drop(first);
        assert!(!consumed_job_ids().contains(&first_id));
        let third = JobGroup::create(L!("third").to_owned(), true);
        assert!(third.job_id().unwrap() > second_id);
        drop(second);
        drop(third);
    }

    /// Verifies: REQ-SHELL-442. Technique: partition. Oracle: invariant (an ID is released by
    /// the group that acquired it, once).
    ///
    /// Releasing an ID that is not in use is a programming error, which panics.
    #[test]
    #[should_panic(expected = "a job ID is released once, by the group that acquired it")]
    fn releasing_a_job_id_not_in_use_panics() {
        JobId::release(JobId(NonZeroU32::MAX));
    }

    /// Verifies: REQ-SHELL-442. Technique: boundary. Oracle: invariant (job IDs are counted up
    /// from the largest in use, below 2^32).
    ///
    /// The ID after the largest a `u32` holds is a programming error, which panics.
    #[test]
    #[should_panic(
        expected = "job IDs are counted up from the largest in use, which stays below 2^32"
    )]
    fn the_job_id_after_the_largest_panics() {
        _ = JobId(NonZeroU32::MAX).next();
    }

    /// Verifies: REQ-SHELL-442. Technique: partition. Oracle: invariant (-1 stands for no job ID
    /// where fish gives one to `fish_job_summary` and to a caller's exit event).
    ///
    /// A group that wants no job ID has none, prints as -1 and holds no ID.
    #[test]
    fn a_group_without_a_job_id_prints_minus_one_and_holds_none() {
        let group = JobGroup::create(L!("begin; end").to_owned(), false);
        assert!(!group.has_job_id());
        assert_eq!(group.job_id(), JobId::NONE);
        assert_eq!(group.job_id().as_num(), -1);
        assert_eq!(group.job_id().to_string(), "-1");
        assert_eq!(group.command(), "begin; end");
        assert!(!group.wants_job_control());
        assert!(!group.wants_terminal());
        assert_eq!(group.pgid(), None);
    }

    /// Verifies: REQ-SHELL-217. Technique: state-transition. Oracle: invariant (a group takes
    /// the terminal only under job control and in the foreground).
    ///
    /// A group under job control that wants the terminal has it only while in the foreground,
    /// and its process group is the one set.
    #[test]
    fn a_group_wants_the_terminal_only_while_it_is_in_the_foreground() {
        let group = JobGroup::create_with_job_control(L!("vim").to_owned(), true);
        assert!(group.wants_job_control());
        assert!(!group.wants_terminal());
        group.set_is_foreground(true);
        assert!(group.wants_terminal());
        group.set_pgid(Pid::new(4242));
        assert_eq!(group.pgid(), Some(Pid::new(4242)));
        assert!(group.tmodes().lock().unwrap().is_none());
        assert!(group.has_job_id());
    }

    /// Verifies: REQ-SHELL-12. Technique: state-transition. Oracle: invariant (the first
    /// signal to cancel a group wins).
    ///
    /// A group is cancelled by the first signal it is given; a later one leaves it as it is.
    #[test]
    fn the_first_signal_to_cancel_a_group_is_the_one_it_keeps() {
        let group = JobGroup::create(L!("sleep 1").to_owned(), false);
        assert_eq!(group.get_cancel_signal(), None);
        group.cancel_with_signal(RawSignal::new(libc::SIGINT));
        group.cancel_with_signal(RawSignal::new(libc::SIGQUIT));
        assert_eq!(
            group.get_cancel_signal(),
            Some(RawSignal::new(libc::SIGINT))
        );
    }

    /// Verifies: REQ-SHELL-442. Technique: partition. Oracle: invariant (a job ID is the number
    /// it was made of).
    ///
    /// A job ID prints as its number.
    #[test]
    fn a_job_id_prints_as_its_number() {
        let id = MaybeJobId(Some(JobId::new(7.try_into().unwrap())));
        assert_eq!(id.as_num(), 7);
        assert_eq!(id.to_wstring(), "7");
    }
}
