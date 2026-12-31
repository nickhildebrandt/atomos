// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wait_handle.rs`; a handle's fields read through
//! its methods, the store's capacity a non-zero count, and its names,
//! documentation and test by atomos's rules.
//!
//! What `wait` and a handler of a process's exit (`function --on-process-exit`)
//! need of a process after its job is gone: its process ID, its job, its
//! command's base name and, once it ended, its status.

use std::cell::Cell;
use std::num::NonZeroUsize;
use std::rc::Rc;

use crate::prelude::*;
use crate::proc::{InternalJobId, Pid};

/// The bits of a job necessary to support 'wait' and '--on-process-exit'.
/// This may outlive the job.
#[derive(Debug)]
pub struct WaitHandle {
    /// The pid of this process.
    pid: Pid,

    /// The internal job ID of the job which contained this process.
    internal_job_id: InternalJobId,

    /// The "base name" of this process.
    /// For example if the process is "/bin/sleep" then this will be 'sleep'.
    base_name: WString,

    /// The status, if completed; None if not completed.
    status: Cell<Option<i32>>,
}

impl WaitHandle {
    /// Construct from a pid, job ID, and base name.
    #[must_use]
    pub fn new(pid: Pid, internal_job_id: InternalJobId, base_name: WString) -> WaitHandleRef {
        Rc::new(WaitHandle {
            pid,
            internal_job_id,
            base_name,
            status: Cell::default(),
        })
    }

    /// The process ID of the process the handle waits for.
    #[must_use]
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// The internal ID of the job that held the process.
    #[must_use]
    pub fn internal_job_id(&self) -> InternalJobId {
        self.internal_job_id
    }

    /// The base name of the process's command: `sleep` for `/bin/sleep`.
    #[must_use]
    pub fn base_name(&self) -> &wstr {
        &self.base_name
    }

    /// Return true if this wait handle is completed.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.status.get().is_some()
    }

    /// Records the status the process ended with, which completes the handle.
    ///
    /// # Panics
    ///
    /// Where the handle is completed already: a process ends once, and its job is reaped once.
    pub fn set_status_and_complete(&self, status: i32) {
        assert!(
            !self.is_completed(),
            "a wait handle is completed once, as its process ends once"
        );
        self.status.set(Some(status));
    }

    /// Return the status, or None if not yet completed.
    #[must_use]
    pub fn status(&self) -> Option<i32> {
        self.status.get()
    }
}

/// A wait handle as its process, its job's store and `wait` share it.
pub type WaitHandleRef = Rc<WaitHandle>;

/// How many wait handles a store keeps by default.
const WAIT_HANDLE_STORE_DEFAULT_LIMIT: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(limit) => limit,
    None => panic!("the default limit of a store of wait handles is a count above zero"),
};

/// Support for storing a list of wait handles, with a max limit set at initialization.
/// Note this class is not safe for concurrent access.
#[derive(Debug)]
pub struct WaitHandleStore {
    /// Map from pid to wait handles.
    cache: lru::LruCache<Pid, WaitHandleRef>,
}

impl Default for WaitHandleStore {
    /// Construct with the default capacity.
    fn default() -> Self {
        Self::with_capacity(WAIT_HANDLE_STORE_DEFAULT_LIMIT)
    }
}

impl WaitHandleStore {
    /// A store that keeps at most `capacity` handles, the least recently added dropped first.
    #[must_use]
    pub fn with_capacity(capacity: NonZeroUsize) -> Self {
        WaitHandleStore {
            cache: lru::LruCache::new(capacity),
        }
    }

    /// Add a wait handle to the store. This may remove the oldest handle, if our limit is exceeded.
    /// It may also remove any existing handle with that pid.
    pub fn add(&mut self, handle: WaitHandleRef) {
        self.cache.put(handle.pid, handle);
    }

    /// Return the wait handle for a pid, or None if there is none.
    /// This is a fast lookup.
    #[must_use]
    pub fn get_by_pid(&self, pid: Pid) -> Option<WaitHandleRef> {
        self.cache.peek(&pid).cloned()
    }

    /// Remove a given wait handle, if present in this store.
    pub fn remove(&mut self, handle: &WaitHandleRef) {
        // Note: this differs from remove_by_pid because we verify that the handle is the same.
        if self
            .cache
            .peek(&handle.pid)
            .is_some_and(|held| Rc::ptr_eq(held, handle))
        {
            self.cache.pop(&handle.pid);
        }
    }

    /// Remove the wait handle for a pid, if present in this store.
    pub fn remove_by_pid(&mut self, pid: Pid) {
        self.cache.pop(&pid);
    }

    /// Iterate over wait handles.
    pub fn iter(&self) -> impl Iterator<Item = &WaitHandleRef> {
        self.cache.iter().map(|(_, handle)| handle)
    }

    /// Copy out the list of all wait handles, returning the most-recently-used first.
    #[must_use]
    pub fn get_list(&self) -> Vec<WaitHandleRef> {
        self.cache
            .iter()
            .map(|(_, handle)| handle.clone())
            .collect()
    }

    /// How many handles the store holds.
    #[must_use]
    pub fn size(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::{WaitHandle, WaitHandleStore};
    use crate::prelude::*;
    use crate::proc::{InternalJobId, Pid};

    /// Verifies: REQ-SHELL-215. Technique: state-transition. Oracle: fish 4.10.0's own test
    /// (`test_wait_handles`).
    ///
    /// A store keeps one handle a process ID, the newest, and past its capacity drops the least
    /// recently added; `wait` finds a job that ended before it began through it.
    #[test]
    fn a_store_keeps_the_newest_handle_a_pid_and_drops_the_oldest_past_its_capacity() {
        fn pid(raw: i32) -> Pid {
            Pid::new(raw)
        }

        let mut handles = WaitHandleStore::with_capacity(NonZeroUsize::new(4).unwrap());
        assert_eq!(handles.size(), 0);

        assert!(handles.get_by_pid(pid(5)).is_none());

        // Duplicate pids drop oldest.
        let internal_job_id = InternalJobId::default();
        handles.add(WaitHandle::new(
            pid(5),
            internal_job_id,
            L!("first").to_owned(),
        ));
        handles.add(WaitHandle::new(
            pid(5),
            internal_job_id,
            L!("second").to_owned(),
        ));
        assert_eq!(handles.size(), 1);
        assert_eq!(handles.get_by_pid(pid(5)).unwrap().base_name(), "second");

        handles.remove_by_pid(pid(123));
        assert_eq!(handles.size(), 1);
        handles.remove_by_pid(pid(5));
        assert_eq!(handles.size(), 0);

        // Test evicting oldest.
        for raw in 1..=5 {
            handles.add(WaitHandle::new(pid(raw), internal_job_id, raw.to_wstring()));
        }
        assert_eq!(handles.size(), 4);

        let entries = handles.get_list();
        let names: Vec<&wstr> = entries.iter().map(|handle| handle.base_name()).collect();
        assert_eq!(names, [L!("5"), L!("4"), L!("3"), L!("2")]);
    }

    /// Verifies: REQ-SHELL-215. Technique: state-transition. Oracle: invariant (a handle is
    /// removed only by itself).
    ///
    /// Removing a handle removes it only where the store still holds that very handle, never a
    /// newer one of the same process ID.
    #[test]
    fn a_handle_removes_only_itself_and_never_a_newer_one_of_its_pid() {
        let mut handles = WaitHandleStore::default();
        let internal_job_id = InternalJobId::default();
        let older = WaitHandle::new(Pid::new(7), internal_job_id, L!("older").to_owned());
        let newer = WaitHandle::new(Pid::new(7), internal_job_id, L!("newer").to_owned());
        handles.add(older.clone());
        handles.add(newer.clone());

        handles.remove(&older);
        assert_eq!(
            handles.get_by_pid(Pid::new(7)).unwrap().base_name(),
            "newer"
        );

        handles.remove(&newer);
        assert!(handles.get_by_pid(Pid::new(7)).is_none());
    }

    /// Verifies: REQ-SHELL-215. Technique: state-transition. Oracle: invariant (a process ends
    /// once).
    ///
    /// A handle is incomplete until its status is set, then complete with that status.
    #[test]
    fn a_handle_is_complete_once_its_status_is_set() {
        let handle = WaitHandle::new(
            Pid::new(9),
            InternalJobId::default(),
            L!("sleep").to_owned(),
        );
        assert!(!handle.is_completed());
        assert_eq!(handle.status(), None);
        handle.set_status_and_complete(3);
        assert!(handle.is_completed());
        assert_eq!(handle.status(), Some(3));
        assert_eq!(handle.pid(), Pid::new(9));
        assert_eq!(handle.internal_job_id(), InternalJobId::default());
    }
}
