// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/universal_notifier/mod.rs`; every other
//! platform's notifier cut; inotify alone; the test helpers' module moved into
//! the inotify notifier's tests, and its documentation by atomos's rules.

use std::os::fd::RawFd;
use std::sync::LazyLock;

mod inotify;

/// The "universal notifier" is an object responsible for broadcasting and receiving universal
/// variable change notifications. These notifications do not contain the change, but merely
/// indicate that the universal variables' file has changed. It is up to the universal variables'
/// subsystem to re-read the file.
///
/// Notifiers may provide a file descriptor to be watched for readability by
/// `poll()`.
///
/// To provide a file descriptor, the notifier overrides `notification_fd()` to return a
/// non-negative fd. This will be added to the descriptors `poll()` watches for reading. If the
/// fd is readable, `notification_fd_became_readable()` will be called; that function should be
/// overridden to return true if the file may have changed.
pub trait UniversalNotifier: Send + Sync {
    /// Triggers a notification.
    fn post_notification(&self);

    /// Returns the fd from which to watch for events.
    fn notification_fd(&self) -> Option<RawFd>;

    /// The `notification_fd` is readable; drain it. Returns true if a notification is considered
    /// to have been posted.
    fn notification_fd_became_readable(&self, fd: RawFd) -> bool;
}

/// A notifier which does nothing.
#[derive(Debug)]
pub struct NullNotifier;

impl UniversalNotifier for NullNotifier {
    fn post_notification(&self) {}

    fn notification_fd(&self) -> Option<RawFd> {
        None
    }

    fn notification_fd_became_readable(&self, _fd: RawFd) -> bool {
        false
    }
}

/// Create a notifier.
#[must_use]
pub fn create_notifier() -> Box<dyn UniversalNotifier> {
    if let Some(notifier) = inotify::InotifyNotifier::new() {
        return Box::new(notifier);
    }
    Box::new(NullNotifier)
}

/// The process's one notifier, made on first use: the one that watches the universal variables'
/// file at its default path. Other instances are possible for testing.
#[must_use]
pub fn default_notifier() -> &'static dyn UniversalNotifier {
    static DEFAULT_NOTIFIER: LazyLock<Box<dyn UniversalNotifier>> = LazyLock::new(create_notifier);
    &**DEFAULT_NOTIFIER
}
