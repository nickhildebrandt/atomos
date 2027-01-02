// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/topic_monitor.rs`; every other platform's code,
//! the self-pipe that stood in for the semaphore among it, and the
//! ThreadSanitizer workarounds cut; its names, errors, documentation and
//! tests by atomos's rules.
//!
//! Topic monitoring support.
//!
//! Topics are conceptually "a thing that can happen." For example, delivery
//! of a SIGINT, a child process exits, etc. It is possible to post to a
//! topic, which means that that thing happened.
//!
//! Associated with each topic is a current generation, which is a 64 bit
//! value. When you query a topic, you get back a generation. If on the next
//! query the generation has increased, then it indicates someone posted to
//! the topic.
//!
//! For example, if you are monitoring a child process, you can query the
//! sigchld topic. If it has increased since your last query, it is possible
//! that your child process has exited.
//!
//! Topic postings may be coalesced. That is there may be two posts to a
//! given topic, yet the generation only increases by 1. The only guarantee
//! is that after a topic post, the current generation value is larger than
//! any value previously queried.
//!
//! Tying this all together is the [`TopicMonitor`]. This provides the
//! current topic generations, and also provides the ability to perform a
//! blocking wait for any topic to change in a particular topic set. This is
//! the real power of topics: you can wait for a sigchld signal OR a thread
//! exit.

use std::fmt;
use std::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use atomos_aosh_common::assert_sync;

use crate::flog::{FloggableDebug, flog};
use crate::wutil::perror_io;
use unnamed_semaphore::Semaphore;

/// The list of topics which may be observed.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub enum Topic {
    /// A SIGHUP, SIGINT or SIGTERM was delivered.
    SigHupIntTerm = 0,
    /// A SIGCHLD was delivered: a child process stopped or ended.
    SigChld = 1,
    /// A process the Shell runs inside itself (a builtin or a function in
    /// a pipeline) ended.
    InternalExit = 2,
}

/// A topic's generation: how many times posts to it were taken in, coalesced
/// posts counted once.
pub type Generation = u64;

/// A generation for each topic: what a waiter last saw, or the monitor's
/// current values.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct GenerationsList {
    /// The generation of [`Topic::SigHupIntTerm`].
    pub sighupintterm: Generation,
    /// The generation of [`Topic::SigChld`].
    pub sigchld: Generation,
    /// The generation of [`Topic::InternalExit`].
    pub internal_exit: Generation,
}

impl FloggableDebug for Topic {}

/// A generation value which indicates the topic is not of interest.
pub const INVALID_GENERATION: Generation = u64::MAX;

impl GenerationsList {
    /// Generation list with every topic at generation 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generation list containing invalid generations only.
    #[must_use]
    pub fn invalid() -> GenerationsList {
        GenerationsList {
            sighupintterm: INVALID_GENERATION,
            sigchld: INVALID_GENERATION,
            internal_exit: INVALID_GENERATION,
        }
    }

    /// Sets the generation for `topic` to `value`.
    pub fn set(&mut self, topic: Topic, value: Generation) {
        match topic {
            Topic::SigHupIntTerm => self.sighupintterm = value,
            Topic::SigChld => self.sigchld = value,
            Topic::InternalExit => self.internal_exit = value,
        }
    }

    /// Return the value for a topic.
    #[must_use]
    pub fn get(&self, topic: Topic) -> Generation {
        match topic {
            Topic::SigHupIntTerm => self.sighupintterm,
            Topic::SigChld => self.sigchld,
            Topic::InternalExit => self.internal_exit,
        }
    }
}

/// A simple binary semaphore: an unnamed semaphore of the C library. Note
/// that `post()` must be async-signal safe, as a signal handler posts.
struct BinarySemaphore(Semaphore);

mod unnamed_semaphore {
    use std::cell::UnsafeCell;
    use std::pin::Pin;

    use nix::errno::Errno;

    use super::die;

    /// This is Box'd so it has a stable address.
    pub(super) struct Semaphore(Pin<Box<UnsafeCell<libc::sem_t>>>);

    impl Semaphore {
        /// A process-private semaphore of value 0, or `None` where the C
        /// library cannot make one.
        pub(super) fn new() -> Option<Self> {
            use std::mem::MaybeUninit;
            let mut sem: Box<MaybeUninit<UnsafeCell<libc::sem_t>>> = Box::new_uninit();
            (unsafe { libc::sem_init(sem.as_mut_ptr().cast(), 0, 0) } == 0).then(|| {
                // SAFETY: `sem_init` succeeded.
                let boxed = unsafe { sem.assume_init() };
                Self(Box::into_pin(boxed))
            })
        }

        /// Raises the semaphore's value, waking a waiter; async-signal safe.
        pub(super) fn post(&self) {
            // SAFETY: `sem_init` succeeded and `sem` is pinned.
            let res = unsafe { libc::sem_post(self.0.get()) };
            // sem_post is non-interruptible.
            if res < 0 {
                die("sem_post");
            }
        }

        /// Waits until the semaphore's value is above 0 and lowers it,
        /// waiting again when a signal interrupts the wait.
        pub(super) fn wait(&self) {
            loop {
                // SAFETY: `sem_init` succeeded and `sem` is pinned.
                match unsafe { libc::sem_wait(self.0.get()) } {
                    0.. => break,
                    _ if Errno::last() == Errno::EINTR => {}
                    // Other errors here are very unexpected.
                    _ => die("sem_wait"),
                }
            }
        }
    }

    impl Drop for Semaphore {
        fn drop(&mut self) {
            // SAFETY: `sem_init` succeeded and `sem` is pinned.
            _ = unsafe { libc::sem_destroy(self.0.get()) };
        }
    }

    // SAFETY: The sem_t is never moved because it's pinned. All of sem_post,
    // sem_wait, sem_destroy are MT-Safe.
    unsafe impl Sync for Semaphore {}
}

/// Says why the semaphore's `call` failed and ends the program: a call that
/// fails only on an invalid semaphore, which the monitor's own never is.
fn die(call: &str) -> ! {
    perror_io(call, &std::io::Error::last_os_error());
    panic!(
        "{call} failed on the topic monitor's semaphore, which is valid while the monitor lives"
    );
}

impl BinarySemaphore {
    /// A semaphore with no post pending.
    ///
    /// Unnamed semaphores are made on Linux alone, where `sem_init` fails
    /// only for a semaphore shared between processes or a value above
    /// `SEM_VALUE_MAX`; other platforms' self-pipe in its place is cut.
    fn new() -> BinarySemaphore {
        let Some(semaphore) = Semaphore::new() else {
            panic!(
                "sem_init failed for a process-private semaphore of value 0, which Linux always makes"
            );
        };
        Self(semaphore)
    }

    /// Release a waiting thread.
    fn post(&self) {
        // Beware, we are in a signal handler.
        self.0.post();
    }

    /// Wait for a post.
    /// This loops on EINTR.
    fn wait(&self) {
        self.0.wait();
    }
}

impl Default for BinarySemaphore {
    fn default() -> Self {
        Self::new()
    }
}

type TopicBitmask = u8;

const fn topic_to_bit(topic: Topic) -> TopicBitmask {
    1 << (topic as u8)
}

// Some stuff that needs to be protected by the same lock.
#[derive(Debug, Default)]
struct Data {
    /// The current values.
    current: GenerationsList,

    /// A flag indicating that there is a current reader.
    /// The 'reader' is responsible for calling `semaphore.wait()`.
    has_reader: bool,
}

/// Sentinel status value indicating that a thread is waiting and needs a wakeup.
/// Note it is an error for this bit to be set and also any topic bit.
const STATUS_NEEDS_WAKEUP: u8 = 128;
type StatusBits = u8;

/// The topic monitor. This permits querying the current generation values
/// for topics, optionally blocking until they increase.
///
/// What we would like to write is that we have a set of topics, and threads
/// wait for changes on a condition variable which is tickled in `post()`. But
/// this can't work because `post()` may be called from a signal handler and
/// condition variables are not async-signal safe. So instead the signal
/// handler announces changes via a binary semaphore.
///
/// In the wait case, what generally happens is: a thread fetches the
/// generations, sees they have not changed, and then decides to try to wait.
/// It does so by atomically swapping in `STATUS_NEEDS_WAKEUP` to the status
/// bits. If that succeeds, it waits on the binary semaphore. The `post()`
/// call will then wake the thread up. If it failed, then either a `post()`
/// call updated the status values (so perhaps there is a new topic post) or
/// some other thread won the race and called `wait()` on the semaphore. Here
/// our thread will wait on the `data_notifier` queue.
#[derive(Default)]
pub struct TopicMonitor {
    data: Mutex<Data>,

    /// Condition variable for broadcasting notifications.
    /// This is associated with `data`'s mutex.
    data_notifier: Condvar,

    /// A status value which describes our current state, managed via atomics.
    /// Three possibilities:
    ///    0:   no changed topics, no thread is waiting.
    ///    128: no changed topics, some thread is waiting and needs wakeup.
    ///    anything else: some changed topic, no thread is waiting.
    ///  Note that if the msb is set (status == 128) no other bit may be set.
    status: AtomicU8,

    /// Binary semaphore used to communicate changes.
    /// If `status` is `STATUS_NEEDS_WAKEUP`, then a thread has committed to
    /// call `wait()` on our semaphore and this must be balanced by the next
    /// call to `post()`. Note only one thread may wait at a time.
    semaphore: BinarySemaphore,
}

impl fmt::Debug for TopicMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TopicMonitor")
            .field("data", &self.data)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

const _: () = assert_sync::<TopicMonitor>();

/// The principal topic monitor. This will be accessed from a signal handler.
static PRINCIPAL: AtomicPtr<TopicMonitor> = AtomicPtr::new(std::ptr::null_mut());

impl TopicMonitor {
    /// Says that `topic`'s thing happened: the next query sees its
    /// generation raised, and a thread waiting for it wakes. Async-signal
    /// safe: the signal handler posts.
    ///
    /// # Panics
    ///
    /// When the monitor's status holds the mark of a waiting thread beside a
    /// topic's bit, which the monitor itself never writes.
    pub fn post(&self, topic: Topic) {
        // Beware, we may be in a signal handler!
        // Atomically update the pending topics.
        let topicbit = topic_to_bit(topic);
        let relaxed = Ordering::Relaxed;

        // CAS in our bit, capturing the old status value.
        let mut oldstatus: StatusBits = 0;
        let mut cas_success = false;
        while !cas_success {
            oldstatus = self.status.load(relaxed);
            // Clear wakeup bit and set our topic bit.
            let mut newstatus = oldstatus;
            newstatus &= !STATUS_NEEDS_WAKEUP; // note: bitwise not
            newstatus |= topicbit;
            cas_success = self
                .status
                .compare_exchange_weak(oldstatus, newstatus, relaxed, relaxed)
                .is_ok();
        }
        // Note that if the STATUS_NEEDS_WAKEUP bit is set, no other bits must be set.
        assert_eq!(
            (oldstatus == STATUS_NEEDS_WAKEUP),
            ((oldstatus & STATUS_NEEDS_WAKEUP) != 0),
            "If STATUS_NEEDS_WAKEUP is set no other bits should be set"
        );

        // If the bit was already set, then someone else posted to this topic and nobody has reacted to
        // it yet. In that case we're done.
        if (oldstatus & topicbit) != 0 {
            return;
        }

        // We set a new bit.
        // Check if we should wake up a thread because it was waiting.
        if (oldstatus & STATUS_NEEDS_WAKEUP) != 0 {
            std::sync::atomic::fence(Ordering::Release);
            self.semaphore.post();
        }
    }

    /// Apply any pending updates to the data.
    /// This accepts data because it must be locked.
    /// Return the updated generation list.
    fn updated_generations_in_data(&self, data: &mut MutexGuard<Data>) -> GenerationsList {
        // Atomically acquire the pending updates, swapping in 0.
        // If there are no pending updates (likely) or a thread is waiting, just return.
        // Otherwise CAS in 0 and update our topics.
        let relaxed = Ordering::Relaxed;
        let mut changed_topic_bits: TopicBitmask = 0;
        let mut cas_success = false;
        while !cas_success {
            changed_topic_bits = self.status.load(relaxed);
            if changed_topic_bits == 0 || changed_topic_bits == STATUS_NEEDS_WAKEUP {
                return data.current;
            }
            cas_success = self
                .status
                .compare_exchange_weak(changed_topic_bits, 0, relaxed, relaxed)
                .is_ok();
        }
        assert_eq!(
            changed_topic_bits & STATUS_NEEDS_WAKEUP,
            0,
            "Thread waiting bit should not be set"
        );

        // Update the current generation with our topics and return it.
        if changed_topic_bits & topic_to_bit(Topic::SigHupIntTerm) != 0 {
            data.current.sighupintterm += 1;
            flog!(
                topic_monitor,
                "Updating topic",
                Topic::SigHupIntTerm,
                "to",
                data.current.sighupintterm
            );
        }
        if changed_topic_bits & topic_to_bit(Topic::SigChld) != 0 {
            data.current.sigchld += 1;
            flog!(
                topic_monitor,
                "Updating topic",
                Topic::SigChld,
                "to",
                data.current.sigchld
            );
        }
        if changed_topic_bits & topic_to_bit(Topic::InternalExit) != 0 {
            data.current.internal_exit += 1;
            flog!(
                topic_monitor,
                "Updating topic",
                Topic::InternalExit,
                "to",
                data.current.internal_exit
            );
        }
        // Report our change.
        self.data_notifier.notify_all();
        data.current
    }

    /// Return the current generation list, opportunistically applying any pending updates.
    fn updated_generations(&self) -> GenerationsList {
        let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        self.updated_generations_in_data(&mut data)
    }

    /// Access the current generations.
    pub fn current_generations(self: &TopicMonitor) -> GenerationsList {
        self.updated_generations()
    }

    /// Access the generation for a topic.
    pub fn generation_for_topic(self: &TopicMonitor, topic: Topic) -> Generation {
        self.current_generations().get(topic)
    }

    /// Given a list of input generations, attempt to update them to something newer.
    /// If `generations` is older, then just return those by reference, and directly return false (not
    /// becoming the reader).
    /// If `generations` is current and there is not a reader, then do not update `generations` and return true,
    /// indicating we should become the reader. Now it is our responsibility to wait on the
    /// semaphore and notify on a change via the condition variable. If `generations` is current, and
    /// there is already a reader, then wait until the reader notifies us and try again.
    fn try_update_generations_maybe_becoming_reader(
        &self,
        generations: &mut GenerationsList,
    ) -> bool {
        let mut become_reader = false;
        let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            // See if the updated generation list has changed. If so we don't need to become the reader.
            let current = self.updated_generations_in_data(&mut data);
            if *generations != current {
                *generations = current;
                break;
            }

            // The generations haven't changed. Perhaps we become the reader.
            // Note we still hold the lock, so this cannot race with any other thread becoming the
            // reader.
            if data.has_reader {
                // We already have a reader, wait for it to notify us and loop again.
                data = self
                    .data_notifier
                    .wait(data)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            // We will try to become the reader.
            // Reader bit should not be set in this case.
            assert_eq!(
                self.status.load(Ordering::Relaxed) & STATUS_NEEDS_WAKEUP,
                0,
                "No thread should be waiting"
            );
            // Try becoming the reader by marking the reader bit.
            let expected_old: StatusBits = 0;
            if self
                .status
                .compare_exchange(
                    expected_old,
                    STATUS_NEEDS_WAKEUP,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                // We failed to become the reader, perhaps because another topic post just arrived.
                // Loop again.
                continue;
            }
            // We successfully did a CAS from 0 -> STATUS_NEEDS_WAKEUP.
            // Now any successive topic post must signal us.
            become_reader = true;
            data.has_reader = true;
            break;
        }
        become_reader
    }

    /// Wait for some entry in the list of generations to change.
    /// Return the new generations.
    fn await_generations(&self, input_generations: &GenerationsList) -> GenerationsList {
        let mut generations = *input_generations;
        while generations == *input_generations {
            let become_reader = self.try_update_generations_maybe_becoming_reader(&mut generations);
            if become_reader {
                // Now we are the reader. Wait on the semaphore, and then update with any changes.
                // Note we no longer hold the lock.
                assert_eq!(
                    generations, *input_generations,
                    "Generations should not have changed if we are the reader."
                );

                // Wait to be woken up.
                self.semaphore.wait();

                // We are finished waiting. We must stop being the reader, and post on the condition
                // variable to wake up any other threads waiting for us to finish reading.
                let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
                generations = data.current;
                assert!(data.has_reader, "We should be the reader");
                data.has_reader = false;
                self.data_notifier.notify_all();
            }
        }
        generations
    }

    /// For each valid topic in `generations`, check to see if the current topic is larger than
    /// the value in `generations`.
    /// If `wait` is set, then wait if there are no changes; otherwise return immediately.
    /// Return true if some topic changed, false if none did.
    /// On a true return, this updates the generation list `generations`.
    pub fn check(&self, generations: &mut GenerationsList, wait: bool) -> bool {
        if generations.sighupintterm == INVALID_GENERATION
            && generations.sigchld == INVALID_GENERATION
            && generations.internal_exit == INVALID_GENERATION
        {
            return false;
        }

        let mut current: GenerationsList = self.updated_generations();
        let mut changed = false;
        loop {
            // Load the topic list and see if anything has changed.
            changed |= bump_generation(&mut generations.sighupintterm, current.sighupintterm);
            changed |= bump_generation(&mut generations.sigchld, current.sigchld);
            changed |= bump_generation(&mut generations.internal_exit, current.internal_exit);

            // If we're not waiting, or something changed, then we're done.
            if !wait || changed {
                break;
            }

            // Wait until our generations change.
            current = self.await_generations(&current);
        }
        changed
    }
}

/// If `mine` is a valid generation older than `theirs`, update it to `theirs`.
/// Return whether `mine` was updated.
fn bump_generation(mine: &mut Generation, theirs: Generation) -> bool {
    if *mine == INVALID_GENERATION {
        return false;
    }
    assert!(
        *mine <= theirs,
        "Incoming generation count exceeded published count"
    );
    if *mine < theirs {
        *mine = theirs;
        true
    } else {
        false
    }
}

/// Initialise the principal monitor.
/// Call before installing signal handlers that use the monitor.
///
/// # Panics
///
/// When the principal monitor was initialised before: the program does it
/// once, at its start.
pub fn init() {
    if PRINCIPAL
        .compare_exchange(
            std::ptr::null_mut(),
            Box::into_raw(Box::default()),
            Ordering::Release,
            Ordering::Relaxed,
        )
        .is_err()
    {
        panic!("the principal topic monitor is initialised once");
    }
}

/// The principal topic monitor, which the signal handler posts to and
/// every waiter for a signal or a job's end checks.
///
/// # Panics
///
/// When [`init`] was not called before: the program calls it at its start,
/// before it installs the signal handlers.
pub fn principal() -> &'static TopicMonitor {
    let principal = PRINCIPAL.load(Ordering::Acquire);
    assert!(
        !principal.is_null(),
        "Principal topic monitor not initialised"
    );
    // SAFETY: This has been initialized with release ordering.
    unsafe { &*principal }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    };

    use super::{GenerationsList, Topic, TopicMonitor};
    use crate::tests::prelude::*;

    #[test]
    fn each_post_raises_its_topics_generation_once_a_check_takes_it_in() {
        let _serial = serial();
        test_init();
        let monitor = TopicMonitor::default();
        let mut generations = GenerationsList::new();
        let topic = Topic::SigChld;
        generations.sigchld = 0;
        assert_eq!(monitor.generation_for_topic(topic), 0);
        let changed = monitor.check(&mut generations, false /* wait */);
        assert!(!changed);
        assert_eq!(generations.sigchld, 0);

        monitor.post(topic);
        let changed = monitor.check(&mut generations, true /* wait */);
        assert!(changed);
        assert_eq!(generations.get(topic), 1);
        assert_eq!(monitor.generation_for_topic(topic), 1);

        monitor.post(topic);
        assert_eq!(monitor.generation_for_topic(topic), 2);
        let changed = monitor.check(&mut generations, true /* wait */);
        assert!(changed);
        assert_eq!(generations.sigchld, 2);
    }

    #[test]
    fn many_waiting_threads_each_see_a_newer_generation_of_the_posted_topic_alone() {
        const THREAD_COUNT: usize = 64;
        let _serial = serial();
        test_init();
        let monitor = Arc::new(TopicMonitor::default());
        let posted = Topic::SigChld;
        let unposted = Topic::SigHupIntTerm;
        let mut generations_lists = vec![GenerationsList::invalid(); THREAD_COUNT];
        let post_count = Arc::new(AtomicU64::new(0));
        for generations in &mut generations_lists {
            *generations = monitor.current_generations();
            post_count.fetch_add(1, Ordering::Relaxed);
            monitor.post(posted);
        }

        let completed = Arc::new(AtomicU32::new(0));
        let mut threads = vec![];

        for mut generations in generations_lists {
            let monitor = Arc::downgrade(&monitor);
            let post_count = Arc::downgrade(&post_count);
            let completed = Arc::downgrade(&completed);
            threads.push(std::thread::spawn(move || {
                for _ in 0..1 << 11 {
                    let before = generations;
                    let _changed = monitor
                        .upgrade()
                        .unwrap()
                        .check(&mut generations, true /* wait */);
                    assert!(before.get(posted) < generations.get(posted));
                    assert!(
                        generations.get(posted)
                            <= post_count.upgrade().unwrap().load(Ordering::Relaxed)
                    );
                    assert_eq!(generations.get(unposted), 0);
                }
                let _amt = completed.upgrade().unwrap().fetch_add(1, Ordering::Relaxed);
            }));
        }

        while completed.load(Ordering::Relaxed) < THREAD_COUNT.try_into().unwrap() {
            post_count.fetch_add(1, Ordering::Relaxed);
            monitor.post(posted);
            std::thread::yield_now();
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
