// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/universal_notifier/inotify.rs`,
//! `src/universal_notifier/test_helpers.rs`; its crate paths renamed to
//! atomos's crates and its names in British spelling; the test helper moved
//! into the tests module, its other platforms' wait cut and the variables'
//! file written as the Shell writes it; and its names, documentation and
//! tests by atomos's rules.

use std::ffi::OsString;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd, RawFd};

use atomos_aosh_widestring::wcs2osstring;
use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};

use crate::env_universal_common::default_vars_path;
use crate::fds::heightenise_fd;
use crate::prelude::*;
use crate::universal_notifier::UniversalNotifier;
use crate::wutil::{wbasename, wdirname};

/// A notifier based on inotify.
pub(crate) struct InotifyNotifier {
    // The inotify instance.
    inotify: Inotify,
    // The basename of the file to watch.
    basename: OsString,
}

impl InotifyNotifier {
    /// Create a notifier at the default `fish_variables` path.
    pub(crate) fn new() -> Option<Self> {
        Self::new_at(&default_vars_path())
    }

    /// Create a notifier at a given path.
    /// The path should be the full path to the `fish_variables` file.
    /// `InotifyNotifier` will watch the parent directory for changes to that file.
    /// It should not watch for modifications to the file itself, because universal variables
    /// are atomically swapped into place.
    pub(crate) fn new_at(path: &wstr) -> Option<Self> {
        let dirname = wdirname(path);
        let basename = wbasename(path);
        let inotify = Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK).ok()?;
        let inotify = heightenise_fd(OwnedFd::from(inotify), true).ok()?;
        // SAFETY: We pass a valid inotify fd.
        let inotify = unsafe { Inotify::from_owned_fd(inotify) };
        inotify
            .add_watch(
                wcs2osstring(dirname).as_os_str(),
                AddWatchFlags::IN_MODIFY | AddWatchFlags::IN_MOVED_TO,
            )
            .ok()?;
        Some(InotifyNotifier {
            inotify,
            basename: wcs2osstring(basename),
        })
    }
}

impl UniversalNotifier for InotifyNotifier {
    // Do nothing to trigger a notification.
    // The notifications are generated from changes to the file itself.
    fn post_notification(&self) {}

    // Returns the fd from which to watch for events.
    fn notification_fd(&self) -> Option<RawFd> {
        Some(self.inotify.as_fd().as_raw_fd())
    }

    // The notification_fd is readable; drain it. Returns true if a notification is considered to
    // have been posted.
    fn notification_fd_became_readable(&self, fd: RawFd) -> bool {
        assert_eq!(fd, self.inotify.as_fd().as_raw_fd(), "unexpected fd");
        let Ok(events) = self.inotify.read_events() else {
            return false;
        };
        events
            .iter()
            .any(|event| event.name.as_ref() == Some(&self.basename))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_aosh_widestring::WString;

    use super::InotifyNotifier;
    use crate::fd_readable_set::poll_fd_readable;
    use crate::fs::{PotentialUpdate, rewrite_via_temporary_file};
    use crate::prelude::*;
    use crate::universal_notifier::UniversalNotifier;

    /// Whether `notifier`'s descriptor is readable now and, drained, says a change was posted.
    fn polled(notifier: &dyn UniversalNotifier) -> bool {
        let Some(fd) = notifier.notification_fd() else {
            return false;
        };
        poll_fd_readable(fd) && notifier.notification_fd_became_readable(fd)
    }

    /// Writes the variables' file at `path` anew as the Shell writes it: a temporary file beside
    /// it, renamed into its place.
    fn rewrite(path: &wstr) {
        rewrite_via_temporary_file(path, |_, new_file| {
            new_file.write_all(b"Random text")?;
            Ok(PotentialUpdate {
                do_save: true,
                data: (),
            })
        })
        .expect("the variables' file is rewritten");
    }

    /// Asserts that each of `notifiers` sees every change another posts -- once, and no other --
    /// the variables' file at `variables_path` rewritten after each post.
    fn each_sees_every_change_of_the_others_once(
        notifiers: &[&dyn UniversalNotifier],
        variables_path: &wstr,
    ) {
        // Nobody should poll yet.
        for (index, &notifier) in notifiers.iter().enumerate() {
            assert!(
                !polled(notifier),
                "notifier {index} polled before notification"
            );
        }

        // Tweak each notifier. Verify that others see it.
        for (poster_index, &poster) in notifiers.iter().enumerate() {
            poster.post_notification();
            // inotify's event is queued by the rename itself, before it returns: no wait follows.
            rewrite(variables_path);

            for (index, &notifier) in notifiers.iter().enumerate() {
                let mut seen = polled(notifier);

                // We aren't concerned with the one who posted, except we do need to poll to drain it.
                if index == poster_index {
                    continue;
                }
                assert!(
                    seen,
                    "notifier {index} did not see notification from {poster_index}"
                );
                // It should not poll again immediately.
                seen = polled(notifier);
                assert!(
                    !seen,
                    "notifier {index} polled twice after notification from {poster_index}"
                );
            }
        }

        // Nobody should poll now.
        for (index, &notifier) in notifiers.iter().enumerate() {
            assert!(
                !polled(notifier),
                "notifier {index} polled after all changes"
            );
        }
    }

    #[test]
    fn inotify_notifiers_of_one_file_each_see_every_other_change_once() {
        let temp_dir = crate::tests::prelude::scratch_directory();
        let fake_uvars_path =
            WString::from(temp_dir.path().join("fish_variables").to_str().unwrap());

        let mut notifiers = Vec::new();
        for _ in 0..16 {
            notifiers.push(
                InotifyNotifier::new_at(&fake_uvars_path).expect("failed to create notifier"),
            );
        }
        let notifiers = notifiers
            .iter()
            .map(|notifier| notifier as &dyn UniversalNotifier)
            .collect::<Vec<_>>();
        each_sees_every_change_of_the_others_once(&notifiers, &fake_uvars_path);
    }
}
