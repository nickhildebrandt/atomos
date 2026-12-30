// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/iothreads.rs`; its items documented and a
//! test of the signaller added.
//!
//! A thread pool for handling operations related to the interactive reader
//! which might block, such as file I/O or completions.

use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::Duration;

use super::{Reader, autosuggestion::AutosuggestionResult, highlighting::HighlightResult};
use crate::fd_monitor::FdEventSignaller;
use crate::threads::{Debounce, ThreadPool};

/// The maximum number of I/O threads in a pool used to service background reader operations.
const IO_MAX_THREADS: usize = 16;

/// A reader callback after some reader I/O operation completes.
pub(super) type Callback = Box<dyn for<'a> FnOnce(&mut Reader<'a>) + Send>;

/// Separate debouncers for various reader operations.
pub(super) struct Debouncers {
    /// The event signaller shared by all debouncers.
    pub(super) event_signaller: Arc<FdEventSignaller>,
    /// Debounce autosuggestion computations.
    pub(super) autosuggestions: Debounce<AutosuggestionResult>,
    /// Debounce syntax highlighting.
    pub(super) highlight: Debounce<HighlightResult>,
    /// Debounce history pager computations. This holds a callback, not a single value,
    /// both to demonstrate the technique and because the callback can capture local variables.
    pub(super) history_pager: Debounce<Callback>,
}

impl Debouncers {
    /// Create the debouncers of one reader, sharing one thread pool and one event signaller,
    /// so that the reader can run its blocking work off its own thread.
    pub(super) fn new() -> Self {
        // These timeouts control how long until a thread is considered abandoned and
        // any queued work is assigned to a new thread.
        const HIGHLIGHT_TIMEOUT: Duration = Duration::from_millis(500);
        const HISTORY_PAGER_TIMEOUT: Duration = Duration::from_millis(500);
        const AUTOSUGGEST_TIMEOUT: Duration = Duration::from_millis(500);
        let pool = ThreadPool::new(1, IO_MAX_THREADS);
        let event_signaller = Arc::new(FdEventSignaller::new());
        Self {
            autosuggestions: Debounce::new(&pool, &event_signaller, AUTOSUGGEST_TIMEOUT),
            highlight: Debounce::new(&pool, &event_signaller, HIGHLIGHT_TIMEOUT),
            history_pager: Debounce::new(&pool, &event_signaller, HISTORY_PAGER_TIMEOUT),
            event_signaller,
        }
    }

    /// Return the read fd of the event signaller.
    /// This may be used with `poll()` or `select()` to multiplex iothread completions with other events.
    pub(super) fn event_signaller_read_fd(&self) -> RawFd {
        self.event_signaller.read_fd_raw()
    }
}

#[cfg(test)]
mod tests {
    use super::Debouncers;

    /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: observation.
    ///
    /// The descriptor a reader waits on becomes readable when one of its
    /// I/O threads signals a result, and is quiet once the signal is
    /// consumed.
    #[test]
    fn signaller_descriptor_is_readable_after_a_signal() {
        let debouncers = Debouncers::new();
        let descriptor = debouncers.event_signaller_read_fd();
        assert!(descriptor >= 0);
        assert!(!crate::fd_readable_set::poll_fd_readable(descriptor));
        debouncers.event_signaller.post();
        assert!(crate::fd_readable_set::poll_fd_readable(descriptor));
        assert!(debouncers.event_signaller.try_consume());
        assert!(!crate::fd_readable_set::poll_fd_readable(descriptor));
    }
}
