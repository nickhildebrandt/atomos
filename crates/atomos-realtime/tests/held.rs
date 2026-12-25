// SPDX-License-Identifier: Apache-2.0

//! The threads a person holds at realtime (`atomos_realtime::held`), held
//! by pidfds of real threads of this test process: one that runs for the
//! whole test, and one that ended before any test began to use it.

use std::os::fd::OwnedFd;
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use atomos_realtime::held::{COMPOSITOR, Full, Held, SOUND_SERVER, Threads};
use atomos_syscall::process::PidfdFlags;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

/// The bound the tests hold a person to: above the service's own, so that
/// a bound of several is seen to be held.
const MOST: usize = 5;

/// A pidfd of a thread that runs as long as the test does.
fn running() -> OwnedFd {
    static RUNNING: OnceLock<OwnedFd> = OnceLock::new();
    RUNNING
        .get_or_init(|| {
            let (told, number) = mpsc::channel();
            std::thread::spawn(move || {
                told.send(atomos_syscall::thread::gettid().expect("its number"))
                    .expect("told");
                // Runs as long as the test does.
                loop {
                    std::thread::park();
                }
            });
            let thread = number.recv().expect("the thread's number");
            atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd")
        })
        .try_clone()
        .expect("a copy")
}

/// A pidfd of a thread that ended.
fn ended() -> OwnedFd {
    static ENDED: OnceLock<OwnedFd> = OnceLock::new();
    ENDED
        .get_or_init(|| {
            let (told, number) = mpsc::channel();
            let (end, ends) = mpsc::channel::<()>();
            let handle = std::thread::spawn(move || {
                told.send(atomos_syscall::thread::gettid().expect("its number"))
                    .expect("told");
                let _ = ends.recv();
            });
            let thread = number.recv().expect("the thread's number");
            let pidfd =
                atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd");
            drop(end);
            handle.join().expect("ended");
            // The kernel says it ended a moment after it left its code.
            let until = Instant::now() + Timeout::Answer.duration();
            while atomos_syscall::process::pidfd_ended(&pidfd) != Ok(true) {
                assert!(Instant::now() < until, "the thread never ended");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the thread's pidfd asked every 1 ms; the event it should wait on instead: the pidfd readable, polled with the remaining bound"
                )]
                std::thread::sleep(Duration::from_millis(1));
            }
            pidfd
        })
        .try_clone()
        .expect("a copy")
}

#[test]
fn a_person_holds_at_most_the_bound_and_a_thread_once() {
    let mut held = Held::new(MOST);
    for thread in 1..=u32::try_from(MOST).expect("small") {
        assert_eq!(held.admits(1000, thread), Ok(()));
        held.keep(1000, thread, running());
    }
    assert_eq!(held.of(1000), MOST);
    // One more is refused, and said.
    let full = held.admits(1000, 999).expect_err("full");
    assert_eq!(
        full,
        Full {
            uid: 1000,
            most: MOST
        }
    );
    assert_eq!(
        atomos_error::said(&full),
        "user 1000 holds 5 threads at realtime already"
    );
    // A thread held already is granted again, and held once.
    assert_eq!(held.admits(1000, 3), Ok(()));
    held.keep(1000, 3, running());
    assert_eq!(held.of(1000), MOST);
    // Another person holds their own.
    assert_eq!(held.admits(1001, 999), Ok(()));
    assert_eq!(held.of(1001), 0);
}

#[test]
fn a_lower_bound_is_held_to_alike() {
    let mut held = Held::new(1);
    assert_eq!(held.admits(7, 1), Ok(()));
    held.keep(7, 1, running());
    assert_eq!(held.admits(7, 2), Err(Full { uid: 7, most: 1 }));
    assert_eq!(
        atomos_error::said(&Full { uid: 7, most: 1 }),
        "user 7 holds 1 threads at realtime already"
    );
}

#[test]
fn a_thread_that_ended_is_let_go_and_its_place_given_again() {
    let mut held = Held::new(MOST);
    for thread in 1..u32::try_from(MOST).expect("small") {
        held.keep(1000, thread, running());
    }
    held.keep(1000, 500, ended());
    held.keep(1001, 501, ended());
    assert_eq!((held.of(1000), held.of(1001)), (MOST, 1));
    // The ended ones are let go as the next call is judged: a place is
    // free again, and the person holding none is let go as well.
    assert_eq!(held.admits(1000, 999), Ok(()));
    assert_eq!((held.of(1000), held.of(1001)), (MOST - 1, 0));
}

#[test]
fn a_holder_is_held_while_a_thread_of_it_runs_and_let_go_once_the_last_ended() {
    let mut held = Held::new(MOST);
    assert!(!held.holds());
    held.keep(1000, 500, ended());
    held.keep(1001, 501, running());
    assert!(held.holds());
    // The ended thread is let go as it is asked, the running one kept.
    assert_eq!((held.of(1000), held.of(1001)), (0, 1));
    // Only threads that ended: held no more, and every person let go.
    let mut ended_alone = Held::new(MOST);
    ended_alone.keep(1000, 500, ended());
    ended_alone.keep(1001, 501, ended());
    assert_eq!((ended_alone.of(1000), ended_alone.of(1001)), (1, 1));
    assert!(!ended_alone.holds());
    assert_eq!((ended_alone.of(1000), ended_alone.of(1001)), (0, 0));
}

#[test]
fn each_asker_holds_what_it_uses() {
    // PipeWire's two data loops (measurement 0188), the compositor's KMS
    // thread (R22.47).
    assert_eq!((SOUND_SERVER, COMPOSITOR), (2, 1));
    assert_eq!(
        Threads::default(),
        Threads {
            sound_server: 2,
            compositor: 1
        }
    );
}

#[test]
fn every_thread_held_is_taken_at_once_and_none_held_after() {
    let mut held = Held::new(MOST);
    held.keep(1001, 9, running());
    held.keep(1000, 8, running());
    held.keep(1000, 7, ended());
    let taken: Vec<(u32, u32)> = held
        .taken()
        .into_iter()
        .map(|(uid, thread, _)| (uid, thread))
        .collect();
    assert_eq!(taken, [(1000, 8), (1000, 7), (1001, 9)]);
    assert_eq!((held.of(1000), held.of(1001)), (0, 0));
    assert_eq!(held.taken().len(), 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_person_is_admitted_exactly_while_under_the_bound_or_held(
        calls in proptest::collection::vec((0_u32..3, 1_u32..40, any::<bool>()), 0..120),
    ) {
        let mut held = Held::new(MOST);
        // What each person holds, by thread number, that runs.
        let mut model: std::collections::BTreeMap<u32, std::collections::BTreeSet<u32>> =
            std::collections::BTreeMap::new();
        for (uid, thread, runs) in calls {
            let holds = model.entry(uid).or_default();
            let expected = holds.len() < MOST || holds.contains(&thread);
            prop_assert_eq!(held.admits(uid, thread).is_ok(), expected);
            if expected {
                if runs {
                    held.keep(uid, thread, running());
                    holds.insert(thread);
                } else {
                    // Granted, and ended at once: let go as it is next asked.
                    held.keep(uid, thread, ended());
                    holds.remove(&thread);
                }
            }
            // Held exactly while some person's thread runs.
            let running_any = model.values().any(|threads| !threads.is_empty());
            prop_assert_eq!(held.holds(), running_any);
        }
    }
}
