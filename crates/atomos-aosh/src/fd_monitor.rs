// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/fd_monitor.rs`; eventfd always used and every
//! other platform's code cut; the end of the monitor's thread awaited as an
//! event rather than polled for, the monitor's drop compiled for the tests
//! alone, and its names, errors, documentation and tests by atomos's rules.

use std::collections::HashMap;
use std::fmt;
use std::os::unix::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use atomos_aosh_common::exit_without_destructors;
use libc::{EFD_CLOEXEC, EFD_NONBLOCK};
use nix::errno::Errno;
use nix::unistd;

use crate::fd_readable_set::{FdReadableSet, Timeout};
use crate::fds::heightenise_fd;
use crate::flog::flog;
use crate::threads::assert_is_background_thread;
use crate::wutil::{perror_io, perror_nix};

/// An event signaller implemented using a file descriptor, so it can plug into
/// [`poll()`](libc::poll).
///
/// This is like a binary semaphore. A call to [`post()`](FdEventSignaller::post) will
/// signal an event, making the fd readable.  Multiple calls to `post()` may be coalesced.
/// This uses eventfd.
/// [`try_consume()`](FdEventSignaller::try_consume) may be used to consume the event.
/// Importantly this is async signal safe. Of course it is `CLOEXEC` as well.
#[derive(Debug)]
pub struct FdEventSignaller {
    fd: OwnedFd,
}

impl FdEventSignaller {
    /// The default constructor will abort on failure (fd exhaustion).
    /// This should only be used during startup.
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "making one opens an eventfd and ends the program when no descriptor is left, \
                  which a default value would hide"
    )]
    pub fn new() -> Self {
        // Note we do not want to use EFD_SEMAPHORE because we are binary (not counting) semaphore.
        let fd = unsafe { libc::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            perror_io("eventfd", &std::io::Error::last_os_error());
            exit_without_destructors(1);
        }
        let Ok(fd) = heightenise_fd(unsafe { OwnedFd::from_raw_fd(fd) }, true) else {
            perror_io("eventfd", &std::io::Error::last_os_error());
            exit_without_destructors(1);
        };
        Self { fd }
    }

    /// Return the fd to read from, for notification.
    #[must_use]
    pub fn read_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Return the fd to read from, for notification.
    #[must_use]
    pub fn read_fd_raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// If an event is signalled, consume it; otherwise return.
    /// This does not block.
    /// This retries on EINTR.
    #[expect(
        clippy::must_use_candidate,
        reason = "a caller may consume the event only to clear it, without asking whether one was there"
    )]
    pub fn try_consume(&self) -> bool {
        // We want to read a single uint64. We do not care about the data which is read.
        const BUFFER_SIZE: usize = size_of::<u64>();
        let mut buffer = [0_u8; BUFFER_SIZE];
        loop {
            return match nix::unistd::read(self.read_fd(), &mut buffer) {
                Ok(amount) => amount > 0,
                Err(Errno::EINTR) => continue,
                Err(error) => {
                    if ![Errno::EAGAIN, Errno::EWOULDBLOCK].contains(&error) {
                        perror_nix("read", error);
                    }
                    false
                }
            };
        }
    }

    /// Mark that an event has been received. This may be coalesced.
    /// This retries on EINTR.
    pub fn post(&self) {
        // eventfd writes uint64.
        let c = 1_u64;
        let mut ret;
        loop {
            let bytes = c.to_ne_bytes();
            ret = unistd::write(unsafe { BorrowedFd::borrow_raw(self.write_fd()) }, &bytes);
            if !matches!(ret, Err(Errno::EINTR)) {
                break;
            }
        }

        if let Err(error) = ret {
            // EAGAIN occurs if the eventfd overflows (very unlikely).
            if ![Errno::EAGAIN, Errno::EWOULDBLOCK].contains(&error) {
                perror_nix("write", error);
            }
        }
    }

    /// Perform a poll to see if an event is received.
    /// If `wait` is set, wait until it is readable; this does not consume the event
    /// but guarantees that the next call to `wait()` will not block.
    /// Return true if readable, false if not readable, or not interrupted by a signal.
    #[cfg(test)]
    #[must_use]
    pub fn poll(&self, wait: bool /* = false */) -> bool {
        let timeout = if wait {
            Timeout::Forever
        } else {
            Timeout::ZERO
        };
        FdReadableSet::is_fd_readable(self.read_fd_raw(), timeout)
    }

    /// Return the fd to write to.
    fn write_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Each item added to [`FdMonitor`] is assigned a unique ID, which is not recycled. Items may
/// have their callback triggered immediately by passing the ID. Zero is a sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FdMonitorItemId(u64);

impl From<FdMonitorItemId> for u64 {
    fn from(value: FdMonitorItemId) -> Self {
        value.0
    }
}

/// The callback type used by [`FdMonitorItem`]. It is passed a mutable reference to the
/// `FdMonitorItem`'s [`FdMonitorItem::fd`]. If the fd is closed, the callback will not
/// be invoked again.
pub type Callback = Box<dyn Fn(&mut Option<OwnedFd>) + Send + Sync>;

/// An item containing an fd and callback, which can be monitored to watch when it becomes readable
/// and invoke the callback.
pub struct FdMonitorItem {
    /// The fd to monitor
    fd: Option<OwnedFd>,
    /// A callback to be invoked when the fd is readable, or for another reason given by the wake reason.
    /// If the fd is invalid on return from the function, then the item is removed from the [`FdMonitor`] set.
    callback: Callback,
}

impl fmt::Debug for FdMonitorItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FdMonitorItem")
            .field("fd", &self.fd)
            .finish_non_exhaustive()
    }
}

impl FdMonitorItem {
    /// Invoke this item's callback because the fd is readable.
    /// If the given fd is closed, it will be removed from the [`FdMonitor`] set.
    fn service(&mut self) {
        (self.callback)(&mut self.fd);
    }
}

/// A thread-safe class which can monitor a set of fds, invoking a callback when any becomes
/// readable (or has been HUP'd).
pub struct FdMonitor {
    /// Our self-signaller, used to wake up the background thread out of `poll()`.
    change_signaller: Arc<FdEventSignaller>,
    /// The data shared between the background thread and the `FdMonitor` instance.
    data: Arc<SharedData>,
    /// The last ID assigned or `0` if none.
    last_id: AtomicU64,
}

impl fmt::Debug for FdMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FdMonitor")
            .field("change_signaller", &self.change_signaller)
            .field("last_id", &self.last_id)
            .finish_non_exhaustive()
    }
}

// We don't want to manually implement `Sync` for `FdMonitor` but we do want to make sure that it's
// always using interior mutability correctly and therefore automatically `Sync`.
const _: () = {
    // It is sufficient to declare the generic function pointers; calling them too would require
    // using `const fn` with Send/Sync constraints which wasn't stabilized until rustc 1.61.0
    fn assert_sync<T: Sync>() {}
    _ = assert_sync::<FdMonitor>;
};

/// Data shared between the `FdMonitor` instance and its associated `BackgroundFdMonitor`.
struct LockedSharedData {
    /// The map of items. This may be modified by the main thread with the mutex locked.
    items: HashMap<FdMonitorItemId, FdMonitorItem>,
    /// Whether the background thread is running.
    running: bool,
    /// Used to signal that the background thread should terminate.
    terminate: bool,
}
struct SharedData {
    /// Note the locking here is very coarse and the lock is held while servicing items.
    /// This means that an item which reads a lot of data may prevent adding other items.
    /// When we do true multithreaded execution, we may want to make the locking more fine-grained (per-item).
    locked: Mutex<LockedSharedData>,

    /// Notified, with `locked` held, when the background thread stops running: what dropping
    /// the monitor waits for.
    stopped: Condvar,

    /// Used to know when the monitor thread is done with an item, in particular, when
    /// it's safe to close its fd.
    /// Modification and reading a baseline value must be done within the `locked` context.
    /// Checking for changes against the baseline can be done without acquiring `locked`.
    poll_generation: (Mutex<usize>, Condvar),
}

/// The background half of the fd monitor, running on its own thread.
struct BackgroundFdMonitor {
    /// Our self-signaller. When this is written to, it means there are new items pending, new items
    /// in the poke list, or terminate has been set.
    change_signaller: Arc<FdEventSignaller>,
    /// The data shared between the background thread and the `FdMonitor` instance.
    data: Arc<SharedData>,
}

impl FdMonitor {
    /// Add an item to the monitor. Returns the [`FdMonitorItemId`] assigned to the item.
    ///
    /// # Panics
    ///
    /// When the id the monitor assigns is in its set already, which its
    /// counter, never recycling an id, does not allow.
    pub fn add(&self, fd: OwnedFd, callback: Callback) -> FdMonitorItemId {
        let item_id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        let item_id = FdMonitorItemId(item_id);
        let item: FdMonitorItem = FdMonitorItem {
            fd: Some(fd),
            callback,
        };
        let start_thread = {
            // Lock around a local region
            let mut data = self
                .data
                .locked
                .lock()
                .unwrap_or_else(PoisonError::into_inner);

            // Assign an id and add the item.
            let old_value = data.items.insert(item_id, item);
            assert!(old_value.is_none(), "Item ID {} already exists!", item_id.0);

            // Start the thread if it hasn't already been started
            let already_started = data.running;
            data.running = true;
            !already_started
        };

        if start_thread {
            flog!(fd_monitor, "Thread starting");
            let background_monitor = BackgroundFdMonitor {
                data: Arc::clone(&self.data),
                change_signaller: Arc::clone(&self.change_signaller),
            };
            crate::threads::spawn(move || {
                background_monitor.run();
            });
        }

        // Tickle our signaller.
        self.change_signaller.post();

        item_id
    }

    /// Calls `callback` with the item's descriptor, while the monitor's
    /// thread cannot service it, if the descriptor is still open.
    ///
    /// # Panics
    ///
    /// When `item_id` names no item: the caller hands only an id [`add`](Self::add)
    /// gave it and [`remove_item`](Self::remove_item) has not taken back.
    pub fn with_fd(&self, item_id: FdMonitorItemId, callback: impl FnOnce(BorrowedFd)) {
        let data = self
            .data
            .locked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(item) = data.items.get(&item_id) else {
            panic!(
                "item {} is not in the monitor: an id is used only between its add and its removal",
                item_id.0
            );
        };
        if let Some(fd) = &item.fd {
            callback(fd.as_fd());
        }
    }

    /// Remove an item from the monitor and return its file descriptor.
    /// Note we may remove an item whose fd is currently being waited on in `poll()`; this is
    /// considered benign because the underlying item will no longer be present and so its
    /// callback will not be invoked.
    ///
    /// # Panics
    ///
    /// When `item_id` is the sentinel 0 or names no item: the caller removes
    /// only an id [`add`](Self::add) gave it, and once.
    pub fn remove_item(&self, item_id: FdMonitorItemId) -> Option<OwnedFd> {
        assert!(item_id.0 > 0, "Invalid item id!");

        let (generation_lock, generation_changed) = &self.data.poll_generation;

        let mut data = self
            .data
            .locked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(removed) = data.items.remove(&item_id) else {
            panic!(
                "item {} is not in the monitor: an id is removed once, after its add",
                item_id.0
            );
        };
        let generation = *generation_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        drop(data);

        // Allow it to recompute the wait set.
        self.change_signaller.post();

        // Wait for poll() to return since we do not know when the caller will close
        // the descriptor and doing so has unspecified results.
        {
            let lock = generation_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            drop(generation_changed.wait_while(lock, |polled| *polled == generation));
        }

        removed.fd
    }

    /// A monitor with no items; its thread starts with the first item added.
    /// It opens an eventfd and ends the program when no descriptor is left.
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "making one opens an eventfd and ends the program when no descriptor is left, \
                  which a default value would hide"
    )]
    pub fn new() -> Self {
        Self {
            data: Arc::new(SharedData {
                locked: Mutex::new(LockedSharedData {
                    items: HashMap::new(),
                    running: false,
                    terminate: false,
                }),
                stopped: Condvar::new(),
                poll_generation: Default::default(),
            }),
            change_signaller: Arc::new(FdEventSignaller::new()),
            last_id: AtomicU64::new(0),
        }
    }
}

impl BackgroundFdMonitor {
    /// Starts monitoring the fd set and listening for new fds to add to the set. Takes ownership
    /// over its instance so that this method cannot be called again.
    fn run(self) {
        assert_is_background_thread();

        let mut fds = FdReadableSet::new();
        let mut item_ids: Vec<FdMonitorItemId> = Vec::new();

        loop {
            // Our general flow is that a client thread adds an item for us to monitor,
            // and we use poll() to wait on it. However, the client thread
            // may then reclaim the item. We are currently blocked in poll():
            // how then do we stop waiting on it?
            //
            // The safest, slowest approach is:
            //  - The background thread waits on poll() for the set of active file descriptors.
            //  - The client thread records a request to remove an item.
            //  - The client thread wakes up the background thread via change_signaller.
            //  - The background thread check for any pending removals, and removes and returns them.
            //  - The client thread accepts the removed item and continues on.
            // However this means a round-trip from the client thread to this background thread,
            // plus additional blocking system calls. This slows down the client thread.
            //
            // A second possibility is that:
            //  - The background thread waits on poll() for the set of active file descriptors.
            //  - The client thread directly removes an item (protected by the mutex).
            //  - After poll() returns the set of active file descriptors, we only invoke callbacks
            //    for items whose file descriptors are still in the set.
            // However this risks the ABA problem: if the client thread reclaims an item, closes its
            // fd, and then adds a new item which happens to get the same fd, we might falsely
            // trigger the callback of the new item even though its fd is not readable.
            //
            // So we use the following approach:
            // - The background thread creates a snapshotted list of active ItemIDs.
            // - The background thread waits in poll() on the set of active file descriptors,
            //   without holding the lock.
            // - The client thread directly removes an item (protected by the mutex).
            // - After poll() returns the set of active file descriptors, we only invoke callbacks
            //   for items whose file descriptors are marked active, and whose ItemID was snapshotted.
            //
            // This avoids the ABA problem because ItemIDs are never recycled. It does have a race where
            // we might poll() on a file descriptor that has been closed or recycled. Thus we must be
            // prepared to handle EBADF. This race is otherwise considered benign.

            // Construct the set of fds to monitor.
            // Our change_signaller is special-cased.
            fds.clear();
            let change_signal_fd = self.change_signaller.read_fd_raw();
            fds.add(change_signal_fd);

            // Grab the lock and snapshot the item_ids. Skip items with invalid fds.
            let mut data = self
                .data
                .locked
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            item_ids.clear();
            item_ids.reserve(data.items.len());
            for (item_id, item) in &data.items {
                if let Some(fd) = &item.fd {
                    fds.add(fd.as_raw_fd());
                    item_ids.push(*item_id);
                }
            }

            // Sort it to avoid the non-determinism of the hash table.
            item_ids.sort_unstable();

            // If we have no items, then we wish to allow the thread to exit, but after a time, so
            // we aren't spinning up and tearing down the thread repeatedly. Set a timeout of 256
            // msec; if nothing becomes readable by then we will exit. We refer to this as the
            // wait-lap.
            let is_wait_lap = item_ids.is_empty();
            let timeout = if is_wait_lap {
                Some(Duration::from_millis(256))
            } else {
                None
            };

            // Call poll().
            // We must release and then re-acquire the lock around poll() to avoid deadlock.
            // Note that while we are waiting in poll(), the client thread may add or remove items;
            // in particular it may even close file descriptors that we are waiting on. That is why
            // we handle EBADF. Note that even if the file descriptor is recycled, we don't invoke
            // a callback for it unless its ItemID is still present.
            drop(data);
            let ret = fds.check_readable(timeout.map_or(Timeout::Forever, Timeout::Duration));
            if ret < 0 && !matches!(Errno::last(), Errno::EINTR | Errno::EAGAIN) {
                // Surprising error
                perror_io("poll", &std::io::Error::last_os_error());
            }

            // Re-acquire the lock.
            data = self
                .data
                .locked
                .lock()
                .unwrap_or_else(PoisonError::into_inner);

            // Signal any thread waiting to remove an item
            let (generation_lock, generation_changed) = &self.data.poll_generation;
            *generation_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner) += 1;
            generation_changed.notify_all();

            // For each item id that we snapshotted, if the corresponding item is still in our
            // set of active items and its fd was readable, then service it.
            for item_id in &item_ids {
                let Some(item) = data.items.get_mut(item_id) else {
                    // Item was removed while we were waiting.
                    // Note there is no risk of an ABA problem because ItemIDs are never recycled.
                    continue;
                };
                if item.fd.as_ref().is_some_and(|fd| fds.test(fd.as_raw_fd())) {
                    item.service();
                }
            }

            // Handle any changes if the change signaller was set. Alternatively, this may be the
            // wait lap, in which case we might want to commit to exiting.
            let change_signalled = fds.test(change_signal_fd);
            if change_signalled || is_wait_lap {
                // Clear the change signaller before processing incoming changes
                self.change_signaller.try_consume();

                if data.terminate || (is_wait_lap && data.items.is_empty() && !change_signalled) {
                    // Maybe terminate is set. Alternatively, maybe we had no items, waited a bit,
                    // and still have no items. It's important to do this while holding the lock,
                    // otherwise we race with new items being added.
                    assert!(
                        data.running,
                        "Thread should be running because we're that thread"
                    );
                    flog!(fd_monitor, "Thread exiting");
                    data.running = false;
                    self.data.stopped.notify_all();
                    break;
                }
            }
        }
    }
}

/// Only a test drops a monitor, so as to leave no stale descriptors behind:
/// the program's own lives in a static for as long as the program
/// (`io.rs`), and the drop is compiled for the tests alone. It waits for the
/// background thread to stop, within the bound of an answer.
#[cfg(test)]
impl Drop for FdMonitor {
    fn drop(&mut self) {
        self.data
            .locked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .terminate = true;
        self.change_signaller.post();

        // The background thread says it stopped by `stopped`, with the lock held.
        let data = self
            .data
            .locked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (data, waited) = self
            .data
            .stopped
            .wait_timeout_while(data, crate::timeout::Timeout::Answer.duration(), |data| {
                data.running
            })
            .unwrap_or_else(PoisonError::into_inner);
        drop(data);
        assert!(
            !waited.timed_out(),
            "the monitor's thread stops once it sees `terminate`"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    use crate::fd_monitor::{FdEventSignaller, FdMonitor};
    use crate::fds::make_autoclose_pipes;
    use crate::tests::prelude::*;
    use crate::timeout::Timeout;

    /// Helper to make an item which counts how many times its callback was invoked.
    ///
    /// This could be structured differently to avoid the `Mutex` on `writer`, but it's not worth it
    /// since this is just used for test purposes.
    struct ItemMaker {
        length_read: AtomicUsize,
        total_calls: AtomicUsize,
        item_id: AtomicU64,
        always_close: bool,
        writer: Mutex<Option<File>>,
        /// Held while `called` is notified, so that a waiter sees each call.
        calls_lock: Mutex<()>,
        /// Notified after each call of the callback.
        called: Condvar,
    }

    impl ItemMaker {
        fn insert_new_into(monitor: &FdMonitor) -> Arc<Self> {
            Self::insert_new_into2(monitor, |_| {})
        }

        fn insert_new_into2<F: Fn(&mut Self)>(monitor: &FdMonitor, config: F) -> Arc<Self> {
            let pipes = make_autoclose_pipes().expect("fds exhausted!");

            let mut result = ItemMaker {
                length_read: 0.into(),
                total_calls: 0.into(),
                item_id: 0.into(),
                always_close: false,
                writer: Mutex::new(Some(File::from(pipes.write))),
                calls_lock: Mutex::new(()),
                called: Condvar::new(),
            };

            config(&mut result);

            let result = Arc::new(result);
            let callback = {
                let result = Arc::clone(&result);
                move |fd: &mut Option<OwnedFd>| result.callback(fd)
            };
            let fd = pipes.read;
            let item_id = monitor.add(fd, Box::new(callback));
            result.item_id.store(u64::from(item_id), Ordering::Relaxed);

            result
        }

        fn callback(&self, fd: &mut Option<OwnedFd>) {
            let mut buffer = [0u8; 1024];
            let read = nix::unistd::read(fd.as_ref().unwrap(), &mut buffer);
            let amount = read.expect("read error!");
            self.length_read.fetch_add(amount, Ordering::Relaxed);
            let was_closed = amount == 0;

            self.total_calls.fetch_add(1, Ordering::Relaxed);
            if was_closed || self.always_close {
                drop(fd.take());
            }
            let _calls = self.calls_lock.lock().unwrap();
            self.called.notify_all();
        }

        /// Write 42 bytes to our write end.
        fn write42(&self) {
            let buffer = [0u8; 42];
            let mut writer = self.writer.lock().expect("Mutex poisoned!");
            writer
                .as_mut()
                .unwrap()
                .write_all(&buffer)
                .expect("Error writing 42 bytes to pipe!");
        }

        /// Waits until the callback was called at least once.
        fn await_a_call(&self) {
            let calls = self.calls_lock.lock().unwrap();
            let (_calls, waited) = self
                .called
                .wait_timeout_while(calls, Timeout::Answer.duration(), |()| {
                    self.total_calls.load(Ordering::Relaxed) == 0
                })
                .unwrap();
            assert!(
                !waited.timed_out(),
                "the monitor's thread calls an item back once its descriptor is readable"
            );
        }
    }

    #[test]
    fn the_monitor_calls_each_item_back_for_what_it_reads_until_its_descriptor_closes() {
        let _serial = serial();
        test_init();
        let monitor = FdMonitor::new();

        // Item which will never receive data or be called.
        let item_never = ItemMaker::insert_new_into(&monitor);

        // Item which should get exactly 42 bytes.
        let item42 = ItemMaker::insert_new_into(&monitor);

        // Item which should get 42 bytes then get notified it is closed.
        let item42_then_close = ItemMaker::insert_new_into(&monitor);

        // Item which should get a callback exactly once.
        let item_oneshot = ItemMaker::insert_new_into2(&monitor, |item| {
            item.always_close = true;
        });

        item42.write42();
        item42_then_close.write42();
        *item42_then_close.writer.lock().expect("Mutex poisoned!") = None;
        item_oneshot.write42();

        // The monitor's thread may need time to be scheduled (fish-shell issue 7699): wait
        // for the oneshot item's callback.
        item_oneshot.await_a_call();

        drop(monitor);

        assert_eq!(item_never.length_read.load(Ordering::Relaxed), 0);

        assert_eq!(item42.length_read.load(Ordering::Relaxed), 42);

        assert_eq!(item42_then_close.length_read.load(Ordering::Relaxed), 42);
        assert_eq!(item42_then_close.total_calls.load(Ordering::Relaxed), 2);

        assert_eq!(item_oneshot.length_read.load(Ordering::Relaxed), 42);
        assert_eq!(item_oneshot.total_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn posts_to_an_event_signaller_coalesce_until_one_consumes_them() {
        let signaller = FdEventSignaller::new();
        assert!(!signaller.try_consume());
        assert!(!signaller.poll(false));

        // Post once.
        signaller.post();
        assert!(signaller.poll(false));
        assert!(signaller.poll(false));
        assert!(signaller.try_consume());
        assert!(!signaller.poll(false));
        assert!(!signaller.try_consume());

        // Posts are coalesced.
        signaller.post();
        signaller.post();
        signaller.post();
        assert!(signaller.poll(false));
        assert!(signaller.poll(false));
        assert!(signaller.try_consume());
        assert!(!signaller.poll(false));
        assert!(!signaller.try_consume());
    }
}
