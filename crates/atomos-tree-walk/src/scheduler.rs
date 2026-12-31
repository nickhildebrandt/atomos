// SPDX-License-Identifier: Apache-2.0

//! The walk: directories read by several threads at once, each reading
//! taken in by the caller's thread alone, in the order the readings
//! arrive, which says what is read next.
//!
//! The threads share a queue of the directories waiting and a flag that
//! the walk is over; the caller's thread waits for their readings on a
//! channel and counts the directories handed out and not yet taken in,
//! so that the walk ends once none is left -- or as soon as the caller
//! says it ends, the directories waiting then dropped unread. A reading
//! that panics ends the walk too: the other threads stop, and the panic
//! is the caller's once they have; and so does a taking-in that panics on
//! the caller's thread, the threads stopped before the panic goes on.
//!
//! With no thread asked for, the caller's thread reads each directory
//! itself and takes it in before it reads the next, in the order they were
//! named: no thread is spawned, and no reading waits to be taken in --
//! a model's walk (rulebook R4.6: a model never spawns a thread).

use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::sync::mpsc;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// The work the threads share: the directories waiting, and whether the
/// walk is over.
#[derive(Debug)]
struct Queue<T> {
    waiting: VecDeque<T>,
    over: bool,
}

/// The tree walked from `first` by `threads` threads at once: each
/// directory read by `read` on one of them, and each reading taken in by
/// `taken` on the caller's thread, in the order the readings arrive, with
/// the directory it was read from -- whose answer is the directories to
/// read next, or that the walk ends. With no thread, on the caller's
/// thread alone, each directory read and taken in in turn.
///
/// `read` decides what a directory's reading is -- its entries, what it
/// was opened as, why it was not -- and `taken` alone decides what a walk
/// is: which entries count, which directories are walked, and when the
/// walk is done. A directory is whatever the caller names it by: a path
/// beneath a [`Root`](crate::Root), with what else the caller keeps of it.
/// Each thread that reads holds a state of its own, made by `state` as it
/// starts and dropped as it ends, which `read` is handed with each
/// directory: a [`Descent`](crate::Descent), whose descriptors on the way
/// down are that thread's alone and none of them outlives the walk.
///
/// Its answer: whether the walk ran to its end -- [`ControlFlow::Continue`]
/// -- or `taken` ended it.
pub fn walk<T, R, S>(
    threads: usize,
    first: T,
    state: impl Fn() -> S + Sync,
    read: impl Fn(&mut S, &T) -> R + Sync,
    mut taken: impl FnMut(T, R) -> ControlFlow<(), Vec<T>>,
) -> ControlFlow<()>
where
    T: Send,
    R: Send,
{
    if threads == 0 {
        return alone(first, &mut state(), &read, &mut taken);
    }
    let queue = Mutex::new(Queue {
        waiting: VecDeque::from([first]),
        over: false,
    });
    let ready = Condvar::new();
    let (sender, receiver) = mpsc::channel::<(T, R)>();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let sender = sender.clone();
            let (queue, ready, state, read) = (&queue, &ready, &state, &read);
            scope.spawn(move || {
                let _ending = Ending { queue, ready };
                let mut own = state();
                while let Some(directory) = next(queue, ready) {
                    let reading = read(&mut own, &directory);
                    // The receiver outlives every directory read: it waits
                    // for each, or the walk ended and it is let go.
                    let _ = sender.send((directory, reading));
                }
            });
        }
        drop(sender);
        // A taking-in that panics ends the walk too: the threads waiting
        // for directories it will never name stop, so that the scope's
        // join, which the panic passes through, ends.
        let _ending = Ending {
            queue: &queue,
            ready: &ready,
        };
        let mut outstanding = 1_usize;
        let mut ended = ControlFlow::Continue(());
        while outstanding > 0
            && let Ok((directory, reading)) = receiver.recv()
        {
            outstanding -= 1;
            match taken(directory, reading) {
                ControlFlow::Continue(directories) => {
                    outstanding += directories.len();
                    lock(&queue).waiting.extend(directories);
                    ready.notify_all();
                }
                ControlFlow::Break(()) => {
                    ended = ControlFlow::Break(());
                    break;
                }
            }
        }
        let mut shared = lock(&queue);
        shared.over = true;
        shared.waiting.clear();
        drop(shared);
        ready.notify_all();
        ended
    })
}

/// The walk on the caller's thread alone: each directory read and taken
/// in before the next, those it names to read next after those waiting.
fn alone<T, R, S>(
    first: T,
    own: &mut S,
    read: &impl Fn(&mut S, &T) -> R,
    taken: &mut impl FnMut(T, R) -> ControlFlow<(), Vec<T>>,
) -> ControlFlow<()> {
    let mut waiting = VecDeque::from([first]);
    while let Some(directory) = waiting.pop_front() {
        let reading = read(own, &directory);
        waiting.extend(taken(directory, reading)?);
    }
    ControlFlow::Continue(())
}

/// A thread's end in the walk: where it panicked, the walk is over, so
/// that the reading threads stop. A reading thread's: their readings'
/// channel closes, and the caller's thread, waiting on it, goes on to the
/// panic. The caller's: the threads it joins on its way out end.
struct Ending<'a, T> {
    queue: &'a Mutex<Queue<T>>,
    ready: &'a Condvar,
}

impl<T> Drop for Ending<'_, T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            lock(self.queue).over = true;
            self.ready.notify_all();
        }
    }
}

/// The next directory to read, waited for; none once the walk is over.
fn next<T>(queue: &Mutex<Queue<T>>, ready: &Condvar) -> Option<T> {
    let mut shared = lock(queue);
    loop {
        if shared.over {
            return None;
        }
        if let Some(directory) = shared.waiting.pop_front() {
            return Some(directory);
        }
        shared = ready.wait(shared).unwrap_or_else(PoisonError::into_inner);
    }
}

/// The queue held, whatever a thread that panicked left it as: a reading
/// does nothing a panic could leave half done.
fn lock<T>(queue: &Mutex<Queue<T>>) -> MutexGuard<'_, Queue<T>> {
    queue.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    use atomos_testkit::timeout::Timeout;

    use super::walk;

    /// The directories of a complete tree of `width` children a level and
    /// `depth` levels, each named by its path of child numbers.
    fn children(path: &[usize], width: usize, depth: usize) -> Vec<Vec<usize>> {
        if path.len() == depth {
            return Vec::new();
        }
        (0..width)
            .map(|child| {
                let mut inner = path.to_vec();
                inner.push(child);
                inner
            })
            .collect()
    }

    /// Verifies: R18.2. Technique: boundary. Oracle: specification.
    ///
    /// Every directory a walk is told of is read once and taken in once,
    /// whatever the number of threads -- none (the caller's own, which
    /// reads every directory itself), one and eight -- against the tree's
    /// count of directories, `1 + w + w^2 + w^3`.
    #[test]
    fn every_directory_is_read_and_taken_in_once_whatever_the_threads() {
        let caller = std::thread::current().id();
        for threads in [0, 1, 8] {
            let reads = AtomicUsize::new(0);
            let mut taken = Vec::new();
            let ended = walk(
                threads,
                Vec::new(),
                || (),
                |(), path: &Vec<usize>| {
                    // Ordering: Relaxed -- a count whose own value is all that is read; the
                    // read-modify-write loses none, and no other data is published through it.
                    reads.fetch_add(1, Ordering::Relaxed);
                    let here = std::thread::current().id() == caller;
                    assert_eq!(here, threads == 0, "read on the caller's thread");
                    children(path, 3, 3)
                },
                |path, below| {
                    taken.push(path);
                    ControlFlow::Continue(below)
                },
            );
            assert_eq!(ended, ControlFlow::Continue(()));
            taken.sort();
            let before = taken.len();
            taken.dedup();
            assert_eq!(taken.len(), before, "{threads} threads: taken in twice");
            assert_eq!(taken.len(), 1 + 3 + 9 + 27, "{threads} threads");
            // Ordering: Relaxed -- the count is read once `walk` has joined its threads,
            // which orders every increment before this load.
            assert_eq!(reads.load(Ordering::Relaxed), taken.len());
        }
    }

    /// Verifies: R4.6. Technique: partition. Oracle: specification.
    ///
    /// Each thread that reads holds a state of its own, made once as it
    /// starts and dropped by the walk's end, so that no descriptor a
    /// [`Descent`](crate::Descent) keeps outlives the walk. Inputs:
    /// equivalence partitioning over the threads -- none (the caller's,
    /// one state) and four (one state each). Judged by: the
    /// states made and dropped, counted, and each reading's state its
    /// thread's own.
    #[test]
    fn each_reading_thread_holds_a_state_of_its_own_until_the_walk_ends() {
        /// A state that counts its drop.
        struct Counted<'a>(&'a AtomicUsize, std::thread::ThreadId);
        impl Drop for Counted<'_> {
            fn drop(&mut self) {
                // Ordering: Relaxed -- a count whose own value is all that is read; the
                // read-modify-write loses none, and no other data is published through it.
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        for (threads, states) in [(0, 1), (4, 4)] {
            let (made, dropped) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let ended = walk(
                threads,
                Vec::new(),
                || {
                    // Ordering: Relaxed -- a count whose own value is all that is read; the
                    // read-modify-write loses none, and no other data is published through it.
                    made.fetch_add(1, Ordering::Relaxed);
                    Counted(&dropped, std::thread::current().id())
                },
                |own: &mut Counted<'_>, path: &Vec<usize>| {
                    assert_eq!(own.1, std::thread::current().id(), "its thread's own");
                    children(path, 3, 3)
                },
                |_, below| ControlFlow::Continue(below),
            );
            assert_eq!(ended, ControlFlow::Continue(()));
            // Ordering: Relaxed -- the counts are read once `walk` has joined its threads,
            // which orders every increment before these loads.
            assert_eq!(made.load(Ordering::Relaxed), states, "{threads} threads");
            assert_eq!(dropped.load(Ordering::Relaxed), states, "{threads} threads");
        }
    }

    /// Verifies: R4.6. Technique: state-transition. Oracle: specification.
    ///
    /// A walk the caller ends -- at the fourth reading, on four threads
    /// and on the caller's own -- takes in nothing more, and says it was
    /// ended.
    #[test]
    fn a_walk_the_caller_ends_takes_in_nothing_more() {
        for threads in [0, 4] {
            let mut taken = 0_usize;
            let ended = walk(
                threads,
                Vec::new(),
                || (),
                |(), path: &Vec<usize>| children(path, 4, 6),
                |_, below| {
                    taken += 1;
                    if taken == 4 {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(below)
                    }
                },
            );
            assert_eq!(ended, ControlFlow::Break(()));
            assert_eq!(taken, 4);
        }
    }

    /// Verifies: R4.6. Technique: fault-injection. Oracle: specification.
    ///
    /// A reading that panics ends the walk with its panic, on the caller's
    /// thread, rather than leaving it to wait for readings no thread makes.
    #[test]
    fn a_reading_that_panics_ends_the_walk_with_its_panic() {
        let walked = std::panic::catch_unwind(|| {
            walk(
                4,
                Vec::new(),
                || (),
                |(), path: &Vec<usize>| {
                    assert!(path.len() < 2, "a reading that fails");
                    children(path, 4, 6)
                },
                |_, below| ControlFlow::Continue(below),
            )
        });
        assert!(walked.is_err(), "the walk ended with the panic");
    }

    /// Verifies: R4.6. Technique: fault-injection. Oracle: specification.
    ///
    /// A taking-in that panics, on the caller's thread, ends the walk with
    /// its panic: the reading threads, waiting for directories it will
    /// never name, stop, rather than holding the caller at their join for
    /// ever (the independent review of filesonsearch, finding 3).
    #[test]
    fn a_taking_in_that_panics_ends_the_walk_with_its_panic() {
        let (ended, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let walked = std::panic::catch_unwind(|| {
                walk(
                    4,
                    Vec::new(),
                    || (),
                    |(), path: &Vec<usize>| children(path, 4, 6),
                    |path, below| {
                        assert!(path.is_empty(), "a taking-in that fails");
                        ControlFlow::Continue(below)
                    },
                )
            });
            // The test waits for this; a walk that hangs never sends.
            let _ = ended.send(walked.is_err());
        });
        assert_eq!(
            heard.recv_timeout(Timeout::Answer.duration()),
            Ok(true),
            "the walk ended with the panic"
        );
    }
}
