// SPDX-License-Identifier: Apache-2.0

//! Directories followed on GLib's loop, for what an app reads of them
//! again whenever one changes -- the table of the applications installed
//! ([`crate::installed`]), the media types' caches ([`crate::media`]): each
//! directory the follow names watched by GIO's file monitor before each
//! read, the monitors made again at each read, so that a directory made
//! since is watched from the next read on; the changes of one turn of the
//! loop read once, as the loop goes idle. Each follow names only
//! directories that are there -- for one not there yet, the nearest
//! directory above it that is (`atomos_desktop_entry::installed::existing_above`)
//! --, never a path not there, which GIO's file monitor would poll every
//! few seconds until it appears: nothing polls. The app holds no source
//! of the event loop's own until it leaves GLib's loop (decision 0393).

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::{Rc, Weak};

use gio::prelude::*;

/// A follow: read again while it is held.
#[derive(Debug)]
pub(crate) struct Followed {
    /// What the follow reads and watches.
    watching: Rc<Watching>,
}

impl Drop for Followed {
    fn drop(&mut self) {
        for monitor in self.watching.monitors.take() {
            monitor.cancel();
        }
    }
}

/// A follow's state, which each of its monitors' handlers holds weakly.
struct Watching {
    /// The directories to watch, as they are now.
    watched: Box<dyn Fn() -> Vec<PathBuf>>,
    /// Reads what is followed and tells it.
    read: Box<dyn Fn()>,
    /// Whether a read is waiting for the loop to go idle.
    pending: Cell<bool>,
    /// GIO's watch of each directory named before the last read.
    monitors: RefCell<Vec<gio::FileMonitor>>,
}

impl std::fmt::Debug for Watching {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Watching")
            .field("pending", &self.pending)
            .field("monitors", &self.monitors)
            .finish_non_exhaustive()
    }
}

/// `read` at once and again whenever one of the directories `watched`
/// named before the last read changes -- an entry added, removed or
/// written there --, while the follow is held, on the thread's default
/// main context: what changed within one turn of GLib's loop is read once,
/// as the loop goes idle.
pub(crate) fn follow(
    watched: impl Fn() -> Vec<PathBuf> + 'static,
    read: impl Fn() + 'static,
) -> Followed {
    let watching = Rc::new(Watching {
        watched: Box::new(watched),
        read: Box::new(read),
        pending: Cell::new(false),
        monitors: RefCell::new(Vec::new()),
    });
    reread(&watching);
    Followed { watching }
}

impl Followed {
    /// Whether a read waits for the loop to go idle: what a test holds a
    /// follow dropped then to.
    #[cfg(test)]
    pub(crate) fn pending(&self) -> bool {
        self.watching.pending.get()
    }
}

/// The watches of `watching` made again for the directories there are
/// now -- GIO's monitor watches a directory's own entries alone -- and
/// what it follows read and told.
fn reread(watching: &Rc<Watching>) {
    for monitor in watching.monitors.take() {
        monitor.cancel();
    }
    let monitors = (watching.watched)()
        .iter()
        .filter_map(|directory| {
            gio::File::for_path(directory)
                .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
                .ok()
        })
        .inspect(|monitor| {
            let weak = Rc::downgrade(watching);
            monitor.connect_changed(move |_, _, _, _| changed(&weak));
        })
        .collect();
    watching.monitors.replace(monitors);
    (watching.read)();
}

/// A change one of the follow's monitors told: read again once the loop
/// goes idle, once for every change of the turn.
fn changed(weak: &Weak<Watching>) {
    // A change told while a read waits is read by that read.
    if weak
        .upgrade()
        .is_some_and(|watching| watching.pending.replace(true))
    {
        return;
    }
    let weak = weak.clone();
    glib::MainContext::ref_thread_default().spawn_local_with_priority(
        glib::Priority::DEFAULT_IDLE,
        async move {
            if let Some(watching) = weak.upgrade() {
                watching.pending.set(false);
                reread(&watching);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::follow;

    /// Verifies: R12.4. Technique: state (read at once; changes read
    /// again, none left waiting once the loop is idle; a change told, the
    /// follow dropped before the loop went idle). Oracle: specification
    /// (what changed is read as the loop goes idle, and a follow ended
    /// reads no more).
    #[test]
    fn changes_are_read_as_the_loop_goes_idle_and_none_after_the_follow_ends() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let directory = tempfile::tempdir()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let watched = directory.path().to_owned();
                let reads = Rc::new(Cell::new(0_u32));
                let counted = Rc::clone(&reads);
                let followed = follow(
                    move || vec![watched.clone()],
                    move || counted.set(counted.get() + 1),
                );
                assert_eq!(reads.get(), 1, "read at once");
                let shown = format!("{followed:?}");
                assert!(shown.contains("monitors"), "{shown}");
                // The loop woken at the deadline at the latest, where no
                // change comes.
                let deadline = Instant::now() + Timeout::Answer.duration();
                let wake = glib::timeout_source_new(
                    Timeout::Answer.duration(),
                    None,
                    glib::Priority::DEFAULT,
                    || glib::ControlFlow::Break,
                );
                wake.attach(Some(&context));
                let written = |name: &str| {
                    std::fs::write(directory.path().join(name), b"")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                };
                written("a");
                written("b");
                while reads.get() < 2 {
                    assert!(Instant::now() < deadline, "not read again");
                    context.iteration(true);
                }
                while context.pending() {
                    context.iteration(false);
                }
                assert!(!followed.pending());
                // Told, not read yet: dropped, it reads no more.
                written("c");
                while !followed.pending() {
                    assert!(Instant::now() < deadline, "the change was not told");
                    context.iteration(true);
                }
                let before = reads.get();
                drop(followed);
                while context.pending() {
                    context.iteration(false);
                }
                assert_eq!(reads.get(), before, "read after the follow ended");
                wake.destroy();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}
