// SPDX-License-Identifier: Apache-2.0

//! The parent's side, its parts alone: the wait's seam and its look, the
//! map, the environment, the cancel, the deadline, the kept helper and
//! the words of every failure. A helper started and asked whole is
//! `tests/parent.rs`'s. Technique: state transitions (the wait's every
//! edge), a property over origins and idle times; oracle: the clock's
//! own moves, the kernel's answers.

use std::cell::RefCell;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::time::{Duration, Instant};

use atomos_monotonic::{Moved, Now as _};
use atomos_syscall::event::PollFlags;
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use super::{
    Cancel, Deadline, Failure, Heard, Held, Kept, Ready, Start, Started, Wake, environment, look,
    looked_again, map, waited,
};
use crate::channel::{self, Channel, Messages, pair};
use crate::launch::{self, Ending};
use crate::tests::refusing;

/// A helper of the tests', its number: one that never ends unasked.
impl Held for u32 {
    fn ended(&mut self) -> bool {
        false
    }
}

/// A helper of the tests', its number and its origin: one that never
/// ends unasked.
impl Held for (u32, u8) {
    fn ended(&mut self) -> bool {
        false
    }
}

/// A helper of the tests' that has ended unasked.
#[derive(Debug, PartialEq, Eq)]
struct Gone(u32);

impl Held for Gone {
    fn ended(&mut self) -> bool {
        true
    }
}

/// A helper of the tests' that its client keeps while it starts: idle
/// only once it is ready.
#[derive(Debug, PartialEq, Eq)]
struct Starting {
    /// Its number.
    number: u32,
    /// Whether it is ready.
    ready: bool,
}

impl Held for Starting {
    fn ended(&mut self) -> bool {
        false
    }

    fn idles(&self) -> bool {
        self.ready
    }
}

atomos_error::error! {
    /// A breach of the tests' helper's protocol.
    #[error("a breach of the test's")]
    #[derive(Debug)]
    struct Broken;
}

/// Messages of the tests': any eight bytes, none beside.
struct Raw;

impl Messages for Raw {
    const LONGEST: usize = 8;
    type Message<'a> = &'a [u8];
    type Malformed = Broken;

    fn read(bytes: &[u8]) -> Result<&[u8], Broken> {
        Ok(bytes)
    }

    fn descriptors(_: &&[u8]) -> &'static [atomos_syscall::fs::FileType] {
        &[]
    }
}

/// A helper of the tests' started from `program` with `arguments`.
fn started(program: &str, arguments: &[&str]) -> Started {
    let arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(std::ffi::OsStr::new).collect();
    Started::start::<Broken>(&Start {
        name: "the test's helper",
        program: std::path::Path::new(program),
        arguments: &arguments,
        input: None,
        further: &[],
    })
    .expect("started")
}

/// `helper`'s next message waited for, as `Started::receive` waits, with
/// `cancel`: what failed, where something did.
fn received(helper: &mut Started, cancel: Option<&Cancel>) -> Result<(), Failure<Broken>> {
    let deadline = Deadline::after(Timeout::Answer.duration());
    helper
        .receive::<Raw, Broken>(&mut Vec::new(), &deadline, cancel)
        .map(drop)
}

/// Verifies: decision 0350 as amended 2026-12-31 (the coordinator's ruling
/// of 2026-12-31 11:14). Technique: partition (an empty message beside
/// one). Oracle: specification -- a parent never sends an empty record,
/// which its helper would read as its end: the send refuses it before a
/// call, and leaves the helper as it is.
#[test]
fn a_parent_never_sends_an_empty_record() {
    let mut helper = started("/bin/sleep", &["60"]);
    let deadline = Deadline::after(Timeout::Answer.duration());
    let said = refusing(&["sendto", "sendmsg"], || {
        helper.send::<Broken>(&[], &[], &deadline, None)
    });
    assert!(
        matches!(
            said,
            Err(Failure::Channel {
                source: channel::Error::Breach(channel::Breach::Empty),
                ..
            })
        ),
        "{said:?}"
    );
    assert!(!helper.ended(), "a helper ended for a send never made");
    helper
        .send::<Broken>(&[1], &[], &deadline, None)
        .expect("a message sent");
}

/// Verifies: decision 0350's one failure. Technique: fault injection --
/// each call of the wait refused by the kernel on the waiting thread
/// alone. Oracle: the failure each says, and whether the helper was ended:
/// a cancel's or a wake's descriptor not made leaves it as it is; a wait,
/// a receive the kernel refused ends it; an end the kernel refused is said
/// as such.
#[test]
fn a_call_of_the_wait_the_kernel_refuses_is_said_and_ends_the_helper_or_says_it_could_not() {
    let mut helper = started("/bin/sleep", &["60"]);
    let cancel = Cancel::new();
    let said = refusing(&["eventfd2"], || received(&mut helper, Some(&cancel)));
    assert!(
        matches!(
            said,
            Err(Failure::Channel {
                source: channel::Error::Kernel(Errno::NOSYS),
                ..
            })
        ),
        "{said:?}"
    );
    let wake = Wake::new();
    let said = refusing(&["eventfd2"], || {
        helper
            .heard::<Raw, Broken>(&mut Vec::new(), &Deadline::never(), &wake)
            .map(drop)
    });
    assert!(
        matches!(
            said,
            Err(Failure::Channel {
                source: channel::Error::Kernel(Errno::NOSYS),
                ..
            })
        ),
        "{said:?}"
    );
    assert!(!helper.ended(), "a helper ended for a cancel never made");
    // The wait refused: the helper ended.
    let said = refusing(&["ppoll"], || received(&mut helper, None));
    assert!(
        matches!(
            said,
            Err(Failure::Channel {
                source: channel::Error::Kernel(Errno::NOSYS),
                ..
            })
        ),
        "{said:?}"
    );
    assert!(helper.ended(), "a helper kept whose wait failed");
    // The receive refused: likewise.
    let mut helper = started("/bin/sleep", &["60"]);
    let said = refusing(&["recvmsg"], || received(&mut helper, None));
    assert!(
        matches!(
            said,
            Err(Failure::Channel {
                source: channel::Error::Kernel(Errno::NOSYS),
                ..
            })
        ),
        "{said:?}"
    );
    // The receive and the end refused: the helper could not be ended, and
    // its value ends it once it is dropped.
    let mut helper = started("/bin/sleep", &["60"]);
    let said = refusing(&["recvmsg", "pidfd_send_signal"], || {
        received(&mut helper, None)
    });
    assert!(matches!(said, Err(Failure::Ending { .. })), "{said:?}");
    drop(helper);
    // A helper that closed its channel, its end refused: said as such.
    let mut done = started("/bin/true", &[]);
    let said = refusing(&["pidfd_send_signal"], || received(&mut done, None));
    assert!(matches!(said, Err(Failure::Ending { .. })), "{said:?}");
}

/// A time the tests count by: one step of the moved clock, or an idle
/// time judged at moments the test gives -- never waited for, so any time
/// serves, and it is the bound the tests wait for an answer by.
fn step() -> Duration {
    Timeout::Answer.duration()
}

/// What a wait without a wake sees.
type Seen = Ready<std::convert::Infallible>;

/// No wake to watch.
const UNWOKEN: Option<(std::os::fd::BorrowedFd<'static>, std::convert::Infallible)> = None;

#[test]
fn a_wait_a_signal_interrupts_is_asked_again_with_only_what_is_left() {
    // Each look answers EINTR, a step having passed: each is given what
    // is left of the five steps, and the wait ends once they are gone.
    let clock = Moved::new();
    let at = clock.now() + step() * 5;
    let asked = RefCell::new(Vec::new());
    let mut look = |left: Option<Duration>| -> Result<Option<Seen>, Errno> {
        asked.borrow_mut().push(left);
        clock.advance(step());
        Err(Errno::INTR)
    };
    assert_eq!(waited(&clock, Some(at), &mut look), Ok(None));
    let left: Vec<Option<Duration>> = (1..=5_u32).rev().map(|s| Some(step() * s)).collect();
    assert_eq!(*asked.borrow(), left);
    assert_eq!(clock.passed(), step() * 5);
}

#[test]
fn a_look_that_finds_nothing_before_the_time_is_asked_again_and_one_that_finds_something_ends_the_wait()
 {
    let clock = Moved::new();
    let at = clock.now() + step() * 3;
    let mut looks = 0;
    let mut look = |left: Option<Duration>| {
        looks += 1;
        assert_eq!(left, Some(step() * 3));
        Ok((looks == 2).then_some(Seen::Channel))
    };
    assert_eq!(waited(&clock, Some(at), &mut look), Ok(Some(Seen::Channel)));
    // No deadline: each look is given no time, and its failure is the
    // wait's.
    let mut look = |left: Option<Duration>| -> Result<Option<Seen>, Errno> {
        assert_eq!(left, None);
        Err(Errno::BADF)
    };
    assert_eq!(waited(&clock, None, &mut look), Err(Errno::BADF));
    // A deadline passed already: no look at all.
    let mut look =
        |_: Option<Duration>| -> Result<Option<Seen>, Errno> { panic!("a look past the deadline") };
    assert_eq!(waited(&clock, Some(clock.now()), &mut look), Ok(None));
}

/// Verifies: decision 0350 (a helper that answers after its deadline is
/// ended at it). Technique: boundary value -- an answer a look finds as
/// the moved clock reaches the deadline, and one a step before it.
/// Oracle: specification: the late answer is the deadline's, nothing
/// ready; the one in time is the channel's.
#[test]
fn an_answer_found_once_the_deadline_passed_is_the_deadlines() {
    let clock = Moved::new();
    let at = clock.now() + step() * 2;
    let mut late = |_: Option<Duration>| -> Result<Option<Seen>, Errno> {
        clock.advance(step() * 2);
        Ok(Some(Seen::Channel))
    };
    assert_eq!(waited(&clock, Some(at), &mut late), Ok(None));
    let clock = Moved::new();
    let at = clock.now() + step() * 2;
    let mut in_time = |_: Option<Duration>| -> Result<Option<Seen>, Errno> {
        clock.advance(step());
        Ok(Some(Seen::Channel))
    };
    assert_eq!(
        waited(&clock, Some(at), &mut in_time),
        Ok(Some(Seen::Channel))
    );
    // Without a deadline, an answer is never late.
    let mut whenever = |_: Option<Duration>| -> Result<Option<Seen>, Errno> {
        clock.advance(step() * 1000);
        Ok(Some(Seen::Channel))
    };
    assert_eq!(waited(&clock, None, &mut whenever), Ok(Some(Seen::Channel)));
    // What else a look finds past the deadline is said as it is: the
    // helper's end, a cancel.
    let clock = Moved::new();
    let at = clock.now() + step();
    let mut ended = |_: Option<Duration>| -> Result<Option<Seen>, Errno> {
        clock.advance(step() * 2);
        Ok(Some(Seen::Ended))
    };
    assert_eq!(waited(&clock, Some(at), &mut ended), Ok(Some(Seen::Ended)));
}

#[test]
fn a_look_sees_the_cancel_first_then_the_channel_then_the_wake_then_the_helpers_end() {
    let (ours, theirs) = pair().expect("a pair");
    let theirs = Channel::of(theirs, channel::FRAMED).expect("a channel");
    let cancel = Cancel::new();
    // A helper of the test's that has ended: /bin/true, waited for by its
    // pidfd's readiness.
    let ended = Started::start::<Broken>(&Start {
        name: "the test's helper",
        program: std::path::Path::new("/bin/true"),
        arguments: &[],
        input: None,
        further: &[],
    })
    .expect("started");
    let pidfd = ended.pidfd();
    ready_to_read(pidfd);
    let waits = Some(Timeout::Answer.duration());
    // Ended, its channel empty: ended.
    assert_eq!(
        look(ours.as_fd(), PollFlags::IN, pidfd, None, UNWOKEN, waits),
        Ok(Some(Seen::Ended))
    );
    // A wake rung: the wake, though the helper ended; a wake not rung is
    // not seen.
    let wake = Wake::new();
    let rung = wake.0.descriptor().expect("made");
    assert_eq!(
        look(
            ours.as_fd(),
            PollFlags::IN,
            pidfd,
            None,
            Some((rung, 7)),
            waits
        ),
        Ok(Some(Ready::Ended))
    );
    wake.ring();
    assert_eq!(
        look(
            ours.as_fd(),
            PollFlags::IN,
            pidfd,
            None,
            Some((rung, 7)),
            waits
        ),
        Ok(Some(Ready::Woken(7)))
    );
    // A message there: the channel, though the helper ended and the wake
    // rang.
    theirs.send_now(&[1], &[]).expect("sent");
    assert_eq!(
        look(
            ours.as_fd(),
            PollFlags::IN,
            pidfd,
            None,
            Some((rung, 7)),
            waits
        ),
        Ok(Some(Ready::Channel))
    );
    // Cancelled: the cancel, whatever else is ready.
    let descriptor = cancel.descriptor().expect("made");
    cancel.cancel();
    assert_eq!(
        look(
            ours.as_fd(),
            PollFlags::IN,
            pidfd,
            Some(descriptor),
            Some((rung, 7)),
            waits
        ),
        Ok(Some(Ready::Cancelled))
    );
}

#[test]
fn a_wake_rung_before_its_descriptor_is_kept_for_it_and_quieted_by_the_wait_it_ended() {
    let wake = Wake::new();
    wake.ring();
    let descriptor = wake.0.descriptor().expect("made");
    assert_eq!(ready(descriptor), PollFlags::IN);
    wake.0.quiet();
    assert!(ready(descriptor).is_empty());
    assert!(!wake.0.is_rung());
    // Quieted while quiet: still quiet.
    wake.0.quiet();
    assert!(ready(descriptor).is_empty());
    // Rung twice: one quiet is enough.
    wake.ring();
    wake.ring();
    assert!(wake.0.is_rung());
    wake.0.quiet();
    assert!(ready(descriptor).is_empty());
    // A wake never watched is quieted without a descriptor.
    let unwatched = Wake::new();
    unwatched.ring();
    unwatched.0.quiet();
    assert!(!unwatched.0.is_rung());
}

#[test]
fn a_helper_seen_ended_with_its_channel_not_ready_is_looked_at_again() {
    // The race of the two looks: the poll saw the pidfd ready and the
    // channel not; the message the helper sent before it ended is found
    // by the second look.
    let (ours, theirs) = pair().expect("a pair");
    let theirs = Channel::of(theirs, channel::FRAMED).expect("a channel");
    assert_eq!(
        looked_again(ours.as_fd(), PollFlags::IN, false, None::<()>, false, true),
        Ok(Some(Ready::Ended))
    );
    // Woken, the helper ended: the wake, its message read after.
    assert_eq!(
        looked_again(ours.as_fd(), PollFlags::IN, false, Some(()), false, true),
        Ok(Some(Ready::Woken(())))
    );
    theirs.send_now(&[1], &[]).expect("sent");
    assert_eq!(
        looked_again(ours.as_fd(), PollFlags::IN, false, None::<()>, false, true),
        Ok(Some(Ready::Channel))
    );
    assert_eq!(
        looked_again(ours.as_fd(), PollFlags::IN, false, None::<()>, false, false),
        Ok(None)
    );
    assert_eq!(
        looked_again(ours.as_fd(), PollFlags::IN, false, None::<()>, true, true),
        Ok(Some(Ready::Channel))
    );
}

#[test]
fn a_cancel_made_before_its_descriptor_rings_it_at_once_and_one_after_rings_it_then() {
    let early = Cancel::new();
    assert!(!early.is_cancelled());
    early.cancel();
    assert!(early.is_cancelled());
    let descriptor = early.descriptor().expect("made");
    assert_eq!(ready(descriptor), PollFlags::IN);
    // Asked again: the same descriptor.
    assert_eq!(
        early.descriptor().expect("made").as_raw_fd(),
        descriptor.as_raw_fd()
    );
    let late = Cancel::new();
    let descriptor = late.descriptor().expect("made");
    assert!(ready(descriptor).is_empty());
    late.cancel();
    assert_eq!(ready(descriptor), PollFlags::IN);
}

/// `descriptor` waited for until it is readable.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn ready_to_read(descriptor: std::os::fd::BorrowedFd<'_>) {
    let mut waited = [atomos_syscall::event::PollFd::new(
        &descriptor,
        PollFlags::IN,
    )];
    atomos_syscall::event::poll(&mut waited, None).expect("waited");
}

/// What `descriptor` is ready for now.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn ready(descriptor: std::os::fd::BorrowedFd<'_>) -> PollFlags {
    let mut waited = [atomos_syscall::event::PollFd::new(
        &descriptor,
        PollFlags::IN,
    )];
    atomos_syscall::event::poll(
        &mut waited,
        Some(&atomos_syscall::time::Timespec::from(Duration::ZERO)),
    )
    .expect("looked");
    waited[0].revents()
}

#[test]
fn a_deadline_is_its_time_from_now_or_none_past_the_clocks_end() {
    let clock = Moved::new();
    let deadline = Deadline::from(&clock, step() * 2);
    assert_eq!(deadline.at, Some(clock.now() + step() * 2));
    assert_eq!(deadline.within(), step() * 2);
    assert_eq!(Deadline::from(&clock, Duration::MAX).at, None);
    let at = Instant::now();
    assert_eq!(
        Deadline::at(at, step()),
        Deadline {
            at: Some(at),
            within: step()
        }
    );
    assert!(Deadline::after(step()).at.is_some());
    assert_eq!(Deadline::never().at, None);
    assert_eq!(Deadline::never().within(), Duration::MAX);
}

#[test]
fn the_map_is_input_channel_standard_error_and_the_further_inputs_from_three_on() {
    let files: Vec<std::fs::File> = (0..4)
        .map(|_| tempfile::tempfile().expect("a file"))
        .collect();
    let numbers = |map: Vec<(std::os::fd::BorrowedFd<'_>, i32)>| -> Vec<i32> {
        map.into_iter().map(|(_, number)| number).collect()
    };
    assert_eq!(
        numbers(map(
            Some(files[0].as_fd()),
            files[1].as_fd(),
            files[2].as_fd(),
            &[files[3].as_fd(), files[0].as_fd()]
        )),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(
        numbers(map(None, files[1].as_fd(), files[2].as_fd(), &[])),
        [1, 2]
    );
}

#[test]
fn the_environment_is_the_launchers_and_the_count_of_the_further_inputs() {
    assert_eq!(environment(0), launch::environment());
    let mut counted = launch::environment();
    counted.push(std::ffi::OsString::from("ATOMOS_HANDED=2"));
    assert_eq!(environment(2), counted);
}

#[test]
fn every_failure_says_itself_with_its_helpers_name() {
    let helper = "the test's helper";
    let said = |failure: Failure<Broken>| failure.to_string();
    assert_eq!(
        said(Failure::Start {
            helper,
            source: launch::Error::Gone
        }),
        "the test's helper could not be started"
    );
    assert_eq!(
        said(Failure::Channel {
            helper,
            source: channel::Error::Kernel(Errno::PIPE)
        }),
        "the test's helper's channel failed"
    );
    assert_eq!(
        said(Failure::Deadline {
            helper,
            within: step()
        }),
        format!(
            "the test's helper had not answered within {:?}, and was ended",
            step()
        )
    );
    assert_eq!(
        said(Failure::Ended {
            helper,
            ending: Ending(ChildStatus::Killed(Signal::SYS))
        }),
        "the test's helper ended before it answered: its filter ended it at a system call off \
         its list (SIGSYS)"
    );
    assert_eq!(
        said(Failure::Cancelled { helper }),
        "the test's helper was ended, its request cancelled"
    );
    assert_eq!(
        said(Failure::Ending {
            helper,
            source: launch::Error::Gone
        }),
        "the test's helper could not be waited for or ended"
    );
    assert_eq!(
        said(Failure::Frame {
            helper,
            breach: channel::Breach::Truncated
        }),
        "the test's helper broke its channel, and was ended"
    );
    assert_eq!(
        said(Failure::Breach {
            helper,
            breach: Broken
        }),
        "the test's helper broke its protocol, and was ended"
    );
}

#[test]
fn a_kept_helper_is_ended_once_idle_and_asked_again_while_not() {
    let started = std::cell::Cell::new(0_u32);
    let start = || -> Result<u32, ()> {
        started.set(started.get() + 1);
        Ok(started.get())
    };
    let idle = step();
    let mut kept: Kept<&str, u32> = Kept::new(idle);
    assert!(!kept.is_kept());
    assert_eq!(kept.idle_until(), None);
    let now = Instant::now();
    assert_eq!(kept.helper("folder", now, start), Ok(&mut 1));
    assert_eq!(kept.idle_until(), Some(now + idle));
    // Asked within its idle time, the same one, its idle time anew.
    let later = now + idle / 2;
    assert_eq!(kept.helper("folder", later, start), Ok(&mut 1));
    kept.rest(later + idle / 2);
    assert!(kept.is_kept());
    kept.rest(later + idle);
    assert!(!kept.is_kept());
    assert_eq!(kept.helper("folder", later, start), Ok(&mut 2));
    // Held, and handed over.
    assert_eq!(kept.held(), Some(&2));
    assert_eq!(kept.take(), Some(2));
    assert_eq!(kept.held(), None);
    assert_eq!(kept.take(), None);
    // A start that fails keeps none.
    kept.end();
    assert_eq!(kept.helper("folder", later, || Err(())), Err(()));
    assert!(!kept.is_kept());
    // An idle time past the clock's end: kept as long as it is asked.
    let mut forever: Kept<&str, u32> = Kept::new(Duration::MAX);
    assert_eq!(forever.helper("folder", now, start), Ok(&mut 3));
    assert_eq!(forever.idle_until(), None);
    // One that ended unasked is replaced at the next request.
    let mut gone: Kept<&str, Gone> = Kept::new(idle);
    assert_eq!(
        gone.helper("folder", now, || Ok::<_, ()>(Gone(1))),
        Ok(&mut Gone(1))
    );
    assert_eq!(
        gone.helper("folder", now, || Ok::<_, ()>(Gone(2))),
        Ok(&mut Gone(2))
    );
    forever.rest(now + idle * 1000);
    assert!(forever.is_kept());
}

/// Verifies: decision 0350 ("Lifetime"), measurement 0554. Technique:
/// state transition (a helper still starting, asked again past its idle
/// time and rested long after it; then ready). Oracle: specification (one
/// that does not idle is kept whatever the time, its idle time none; once
/// ready, it is judged idle as every other).
#[test]
fn a_helper_still_starting_is_kept_whatever_the_time_and_idles_once_ready() {
    let idle = step();
    let mut kept: Kept<&str, Starting> = Kept::new(idle);
    let now = Instant::now();
    let start = |number: u32| {
        move || {
            Ok::<_, ()>(Starting {
                number,
                ready: false,
            })
        }
    };
    assert_eq!(
        kept.helper("search", now, start(1)).map(|held| held.number),
        Ok(1)
    );
    assert_eq!(kept.idle_until(), None);
    kept.rest(now + idle * 1000);
    assert!(kept.is_kept());
    // Asked long after: the same one, not another started.
    let later = now + idle * 1000;
    let held = kept.helper("search", later, start(2)).expect("kept");
    assert_eq!(held.number, 1);
    held.ready = true;
    // Ready: idle from its last request on.
    assert_eq!(kept.idle_until(), Some(later + idle));
    kept.rest(later + idle);
    assert!(!kept.is_kept());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0350 ("Lifetime"). Technique: property over
    /// sequences of requests, each of an origin of three and a pause.
    /// Oracle: a model -- the helper that answers a request was started
    /// for its origin, and is the one before it only where that one was
    /// of the same origin and asked within the idle time.
    #[test]
    fn a_kept_helper_ends_on_idle_and_never_serves_a_second_origin(
        requests in proptest::collection::vec((0_u8..3, 0_u32..60), 1..40),
    ) {
        // Pauses of up to twice the idle time, in thirtieths of it.
        let idle = step();
        let mut kept: Kept<u8, (u32, u8)> = Kept::new(idle);
        let mut starts = 0_u32;
        let mut now = Instant::now();
        let mut before: Option<((u32, u8), Instant)> = None;
        for (origin, pause) in requests {
            now += idle / 30 * pause;
            let served = *kept
                .helper(origin, now, || -> Result<(u32, u8), ()> {
                    starts += 1;
                    Ok((starts, origin))
                })
                .expect("started");
            prop_assert_eq!(served.1, origin);
            let same = before.is_some_and(|((_, held), asked)| {
                held == origin && now.duration_since(asked) < idle
            });
            if same {
                prop_assert_eq!(Some(served.0), before.map(|((number, _), _)| number));
            } else {
                prop_assert!(before.is_none_or(|((number, _), _)| number != served.0));
            }
            before = Some((served, now));
        }
    }
}

/// Verifies: decision 0350's one wait: a receive whose cancel was rung
/// ends the helper and says it was cancelled, rather than waiting for a
/// message that does not come. Technique: state transition (a helper that
/// sends nothing; its cancel rung before the wait). Oracle: the failure the
/// wait is specified to say, and the helper ended.
#[test]
fn a_receive_whose_cancel_was_rung_ends_the_helper_and_says_so() {
    let mut helper = started("/bin/sleep", &["60"]);
    let cancel = Cancel::new();
    cancel.cancel();
    let said = received(&mut helper, Some(&cancel));
    assert!(matches!(said, Err(Failure::Cancelled { .. })), "{said:?}");
    assert!(helper.ended(), "the cancelled helper ended");
}

/// Verifies: decision 0350's one wait for a helper that runs one long
/// request: a wait whose caller's wake was rung hands it on and leaves the
/// helper as it is, the wake quieted for the next. Technique: state
/// transition (a helper that sends nothing; its caller's wake rung before
/// the wait). Oracle: the wait's specified answer, `Heard::Woken`, the
/// helper still running, and the wake no longer rung.
#[test]
fn a_wait_whose_wake_was_rung_hands_it_on_and_leaves_the_helper_running() {
    let mut helper = started("/bin/sleep", &["60"]);
    let wake = Wake::new();
    wake.ring();
    let mut buffer = Vec::new();
    let heard = helper
        .heard::<Raw, Broken>(&mut buffer, &Deadline::never(), &wake)
        .expect("heard");
    assert!(matches!(heard, Heard::Woken), "{heard:?}");
    assert!(!wake.0.is_rung(), "the wake quieted");
    assert!(!helper.ended(), "the helper left running");
    let ended = helper.end().expect("ended");
    assert_eq!(ended, ChildStatus::Killed(Signal::KILL));
}

/// Verifies: decision 0350's one wait: a helper that ends without a word
/// while a process it left behind still holds its channel open is said as
/// ended, with how it ended, rather than waited for until the deadline.
/// Technique: state transition (a shell that leaves a sleep holding its
/// channel and exits at once). Oracle: the failure the wait is specified
/// to say, `Failure::Ended` with the shell's exit status 0. The sleep's end
/// is waited for, its channel closed, so that the test leaves no process
/// running.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_helper_that_ended_while_its_channel_stays_open_is_said_ended() {
    let mut helper = started("/bin/sh", &["-c", "sleep 2 & exit 0"]);
    let said = received(&mut helper, None);
    assert!(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(0)),
                ..
            })
        ),
        "{said:?}"
    );
    let mut closed = [atomos_syscall::event::PollFd::new(
        &helper.channel,
        PollFlags::IN,
    )];
    let within = atomos_syscall::time::Timespec::from(Timeout::Answer.duration());
    atomos_syscall::event::poll(&mut closed, Some(&within)).expect("polled");
    assert!(
        matches!(helper.channel.frame(&mut [0; 16], false), Ok(None)),
        "the sleep ended, its channel closed"
    );
}
