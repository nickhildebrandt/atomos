// SPDX-License-Identifier: Apache-2.0

//! The one wait for the clock (decisions 0207 and 0078): what `atomos-time
//! wait` and the updater's check of the minimum version both wait by, run
//! over wakings a test lays out, over a runtime directory of the test's
//! own, and once on this host's kernel.

use std::time::Duration;

use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_time_record::waiting::{
    Error, MARKER, UNSETTABLE, Waited, Woken, on_the_machine, synchronisation, wait, wait_on,
};

/// A waiter's wakings as a test lays them out, and how many were asked.
struct Wakings {
    /// What each waking answers, in turn.
    answers: Vec<Result<bool, Errno>>,
    /// How many were asked.
    asked: usize,
    /// Whether anything can set the clock, as the synchroniser said.
    settable: bool,
}

impl Wakings {
    fn of(answers: &[Result<bool, Errno>]) -> Self {
        Self {
            answers: answers.to_vec(),
            asked: 0,
            settable: true,
        }
    }
}

impl Woken for Wakings {
    fn settable(&self) -> bool {
        self.settable
    }

    fn woken(&mut self, _within: Duration) -> Result<bool, Error> {
        let answer = self.answers[self.asked];
        self.asked += 1;
        answer.map_err(Error::Unwaited)
    }
}

/// The kernel's word on a clock synchronised within two milliseconds.
const SET: (bool, i64) = (false, 2_000);

/// The kernel's word on a clock not synchronised.
const UNSET: (bool, i64) = (true, 16_000_000);

#[test]
fn the_wait_ends_at_the_first_look_where_the_kernel_says_synchronised_already() {
    // The marker made, and the clock synchronised, before the waiter
    // watched: the first look releases it, no waking asked.
    let mut wakings = Wakings::of(&[]);
    assert_eq!(
        wait(Timeout::Answer.duration(), &mut || Ok(SET), &mut wakings),
        Ok(Waited::Synchronised {
            maximum_error: 2_000
        })
    );
    assert_eq!(wakings.asked, 0);
}

#[test]
fn the_wait_looks_again_at_each_waking_until_the_kernel_says_synchronised() {
    // A marker made while the kernel does not say so yet -- a waking
    // that does not release -- and then a waking with the kernel saying it.
    let mut asked = 0;
    let mut read = || {
        asked += 1;
        Ok(if asked < 3 { UNSET } else { SET })
    };
    let mut wakings = Wakings::of(&[Ok(true), Ok(true)]);
    let waited = wait(Timeout::Answer.duration(), &mut read, &mut wakings);
    assert_eq!(
        waited,
        Ok(Waited::Synchronised {
            maximum_error: 2_000
        })
    );
    assert_eq!((asked, wakings.asked), (3, 2));
}

#[test]
fn a_marker_without_the_kernel_s_word_releases_no_waiter() {
    // Woken twice -- the marker -- and the kernel never saying the clock
    // is synchronised: the waiter's time runs out all the same.
    let mut asked = 0;
    let mut read = || {
        asked += 1;
        Ok(UNSET)
    };
    let mut wakings = Wakings::of(&[Ok(true), Ok(true), Ok(false)]);
    assert_eq!(
        wait(Timeout::Answer.duration(), &mut read, &mut wakings),
        Ok(Waited::Elapsed {
            within: Timeout::Answer.duration()
        })
    );
    assert_eq!((asked, wakings.asked), (3, 3));
}

#[test]
fn a_waiter_told_that_nothing_can_set_the_clock_ends_at_once_never_synchronised() {
    // The kernel looked at first: a clock synchronised still releases it.
    let mut unsettable = Wakings::of(&[]);
    unsettable.settable = false;
    assert_eq!(
        wait(Timeout::Answer.duration(), &mut || Ok(SET), &mut unsettable),
        Ok(Waited::Synchronised {
            maximum_error: 2_000
        })
    );
    // Not synchronised, and nothing can set it: ended as its time ran out,
    // at once, with no waking asked.
    let started = std::time::Instant::now();
    assert_eq!(
        wait(
            Timeout::Answer.duration(),
            &mut || Ok(UNSET),
            &mut unsettable
        ),
        Ok(Waited::Unsettable)
    );
    assert!(started.elapsed() < Timeout::Answer.duration());
    assert_eq!(unsettable.asked, 0);
    // On the machine: the synchroniser's marker beside its record.
    let root = tempfile::tempdir().expect("a directory");
    let directory = root.path().join("atomos-time");
    std::fs::create_dir(&directory).expect("made");
    std::fs::write(directory.join(UNSETTABLE), "").expect("marked");
    assert_eq!(
        wait_on(&directory, Timeout::Answer.duration(), &mut || Ok(UNSET)),
        Ok(Waited::Unsettable)
    );
}

#[test]
fn the_wait_gives_up_when_its_time_is_up_or_the_kernel_will_not_say() {
    assert_eq!(
        wait(
            Duration::ZERO,
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Ok(false)])
        ),
        Ok(Waited::Elapsed {
            within: Duration::ZERO
        })
    );
    assert_eq!(
        wait(
            Timeout::Answer.duration(),
            &mut || Err(Errno::PERM),
            &mut Wakings::of(&[])
        ),
        Err(Error::Unread(Errno::PERM))
    );
    assert_eq!(
        wait(
            Timeout::Answer.duration(),
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Err(Errno::BADF)])
        ),
        Err(Error::Unwaited(Errno::BADF))
    );
}

#[test]
fn a_waiter_on_the_machine_is_released_by_the_service_started_again_and_marking() {
    // The time service's runtime directory not there as the waiter starts,
    // made, taken away and made again -- the service restarted -- and its
    // marker made as the kernel says the clock is synchronised: the waiter
    // is woken by it, long before its time is up.
    let root = tempfile::tempdir().expect("a directory");
    let directory = root.path().join("atomos-time");
    let synchronised = std::sync::atomic::AtomicBool::new(false);
    let started = std::time::Instant::now();
    let waited = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            wait_on(&directory, Timeout::Answer.duration(), &mut || {
                Ok(if synchronised.load(std::sync::atomic::Ordering::SeqCst) {
                    SET
                } else {
                    UNSET
                })
            })
        });
        std::fs::create_dir(&directory).expect("made");
        std::fs::remove_dir(&directory).expect("taken away");
        std::fs::create_dir(&directory).expect("made again");
        synchronised.store(true, std::sync::atomic::Ordering::SeqCst);
        std::fs::write(directory.join(MARKER), "").expect("marked");
        waiter.join().expect("the waiter ends")
    });
    assert_eq!(
        waited,
        Ok(Waited::Synchronised {
            maximum_error: 2_000
        })
    );
    assert!(started.elapsed() < Timeout::Answer.duration());
}

#[test]
fn a_waiter_on_the_machine_runs_out_or_fails_where_nothing_can_be_watched() {
    let root = tempfile::tempdir().expect("a directory");
    assert_eq!(
        wait_on(
            &root.path().join("atomos-time"),
            Duration::ZERO,
            &mut || { Ok((true, 0)) }
        ),
        Ok(Waited::Elapsed {
            within: Duration::ZERO
        })
    );
    assert_eq!(
        wait_on(
            &root.path().join("missing").join("atomos-time"),
            Timeout::Answer.duration(),
            &mut || panic!("the kernel asked with nothing watched")
        ),
        Err(Error::Unwatched(Errno::NOENT))
    );
}

#[test]
fn how_a_wait_ended_is_said_and_at_which_weight() {
    // Requirement: decision 0078 as amended 2026-12-26 -- the time service
    // and the updater say a wait's end in the same words and by the same
    // rule: information where the clock is synchronised, a warning where
    // it is not. Technique: every end of a wait, and every failure with
    // its cause. Oracle: the words `atomos-time wait` said before the
    // wait was shared.
    let synchronised = Waited::Synchronised { maximum_error: 7 };
    assert_eq!(
        synchronised.to_string(),
        "the clock is synchronised, within 7 microseconds"
    );
    assert!(synchronised.synchronised() && !synchronised.warning());
    assert!(
        Waited::Unsettable
            .to_string()
            .contains("nothing this machine reaches can set it")
    );
    assert!(!Waited::Unsettable.synchronised() && Waited::Unsettable.warning());
    let within = Timeout::Answer.duration();
    assert_eq!(
        Waited::Elapsed { within }.to_string(),
        format!(
            "the clock is not synchronised after {} s: no source met the quorum yet",
            within.as_secs()
        )
    );
    assert!(Waited::Elapsed { within }.warning());
    assert_eq!(
        // A twentieth of the answer's thirty seconds: a part of one.
        Waited::Elapsed {
            within: within / 20
        }
        .to_string(),
        "the clock is not synchronised after 1.5 s: no source met the quorum yet",
        "a part of a second, as `atomos-time wait 1500ms` asks it, said"
    );
    for (error, said) in [
        (
            Error::Unread(Errno::PERM),
            "the kernel would not say how the clock stands",
        ),
        (
            Error::Unwatched(Errno::NOENT),
            "the clock's changes could not be watched",
        ),
        (
            Error::Unwaited(Errno::BADF),
            "the clock's changes could not be waited for",
        ),
        (
            Error::Unheard(Unreadable::Kernel(Errno::BADF)),
            "what the clock's changes told could not be read",
        ),
    ] {
        assert_eq!(error.to_string(), said);
        assert!(
            std::error::Error::source(&error).is_some(),
            "{said}: its cause"
        );
    }
}

#[test]
fn the_machine_s_wait_asked_once_answers_as_the_kernel_says_the_clock_stands() {
    // Nothing waited for: the kernel asked once, beside the runtime
    // directory of the time service, which a test's machine may not
    // have -- its parent, /run, is there.
    let (unsynchronised, maximum_error) =
        synchronisation().expect("the kernel says how the clock stands");
    let waited = on_the_machine(Duration::ZERO).expect("the clock asked");
    assert_eq!(
        waited.synchronised(),
        atomos_syscall::time::synchronised(unsynchronised, maximum_error),
        "{waited}"
    );
}
