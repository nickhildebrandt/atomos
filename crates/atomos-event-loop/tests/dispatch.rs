// SPDX-License-Identifier: Apache-2.0

//! The loop as its users drive it: sources inserted, their events handed
//! to their callbacks with the dispatch's data, and what each asks of the
//! loop afterwards carried out.

mod common;

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    Error, EventLoop, EventSource, Generic, Interest, LoopHandle, Poll, PostAction, Readiness,
    TimeoutAction, Timer, Token, TokenFactory,
};
use atomos_testkit::timeout::Timeout;

use common::{Failed, look};

/// A descriptor whose callback fails as a reader does.
type Readable<F> = Generic<F, io::Error>;

/// A pipe's ends: a source reads the one, the test writes the other.
fn pipe() -> (OwnedFd, File) {
    let (reader, writer) = io::pipe().expect("a pipe");
    (reader.into(), File::from(OwnedFd::from(writer)))
}

#[test]
fn a_timer_fires_once_and_leaves_the_loop() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    handle
        .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
            *fired += 1;
            TimeoutAction::Drop
        })
        .expect("inserted");
    assert_eq!(format!("{handle:?}"), "LoopHandle { sources: 1, .. }");
    let mut fired = 0;
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut fired)
        .expect("dispatched");
    look(&mut event_loop, &mut fired);
    assert_eq!(fired, 1);
    assert_eq!(
        format!("{event_loop:?}"),
        "EventLoop { handle: LoopHandle { sources: 0, .. }, .. }"
    );
}

#[test]
fn a_timer_asked_to_fire_again_does_until_it_is_dropped() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
            *fired += 1;
            if *fired < 3 {
                TimeoutAction::ToDuration(Duration::ZERO)
            } else {
                TimeoutAction::Drop
            }
        })
        .expect("inserted");
    let mut fired = 0;
    for _ in 0..5 {
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut fired)
            .expect("dispatched");
        if fired == 3 {
            break;
        }
    }
    look(&mut event_loop, &mut fired);
    assert_eq!(fired, 3);
}

#[test]
fn a_readable_descriptor_is_dispatched_with_the_loop_s_data_until_it_is_read() {
    let mut event_loop = EventLoop::<Vec<u8>>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    let file = Rc::new(File::from(reader.try_clone().expect("a second descriptor")));
    let read = Rc::clone(&file);
    event_loop
        .handle()
        .insert_source(Readable::new(reader), move |_, bytes: &mut Vec<u8>| {
            let mut byte = [0];
            (&*read).read_exact(&mut byte)?;
            bytes.push(byte[0]);
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut bytes = Vec::new();
    look(&mut event_loop, &mut bytes);
    assert_eq!(bytes, b"");
    writer.write_all(b"ab").expect("written");
    // Level-triggered: told at each dispatch while there is something left.
    look(&mut event_loop, &mut bytes);
    look(&mut event_loop, &mut bytes);
    look(&mut event_loop, &mut bytes);
    assert_eq!(bytes, b"ab");
}

/// A wait takes in 32 ready descriptors at most: one that took in as many
/// says so, and the next tells those it left first; one that took in fewer
/// does not.
#[test]
fn a_wait_that_took_in_all_it_takes_says_so_and_the_next_tells_the_rest() {
    let mut event_loop = EventLoop::<Vec<usize>>::new().expect("a loop");
    let mut writers = Vec::new();
    for index in 0..40 {
        let (reader, mut writer) = pipe();
        writer.write_all(b"x").expect("written");
        writers.push(writer);
        event_loop
            .handle()
            .insert_source(Readable::new(reader), move |_, told: &mut Vec<usize>| {
                told.push(index);
                Ok(PostAction::Continue)
            })
            .expect("inserted");
    }
    let mut told = Vec::new();
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    assert!(event_loop.filled());
    assert_eq!(told.len(), 32);
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    told.sort_unstable();
    told.dedup();
    assert_eq!(told, (0..40).collect::<Vec<_>>());
    let mut few = EventLoop::<Vec<usize>>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    few.handle()
        .insert_source(Readable::new(reader), |_, told: &mut Vec<usize>| {
            told.push(0);
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut told = Vec::new();
    few.dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    assert_eq!((told, few.filled()), (vec![0], false));
}

#[test]
fn a_source_inserted_by_a_callback_is_dispatched_from_the_next_wait_on() {
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let handle = event_loop.handle();
    let inner = handle.clone();
    handle
        .insert_source(Timer::from_duration(Duration::ZERO), move |_, seen| {
            seen.push("first");
            inner
                .insert_source(Timer::from_duration(Duration::ZERO), |_, seen| {
                    seen.push("second");
                    TimeoutAction::Drop
                })
                .expect("inserted from the callback");
            TimeoutAction::Drop
        })
        .expect("inserted");
    let mut seen = Vec::new();
    look(&mut event_loop, &mut seen);
    assert_eq!(seen, ["first"]);
    look(&mut event_loop, &mut seen);
    assert_eq!(seen, ["first", "second"]);
}

/// Verifies: decision 0149 §4 ("every failure is returned"), its amendment
/// of 2026-12-23 (a source's error its own type). Technique: partition.
/// Oracle: specification, CONTRIBUTING §6 (the cause a caller may inspect
/// is `source()` of its own type).
#[test]
fn a_failing_callback_ends_the_dispatch_with_its_own_error_as_the_cause() {
    let mut event_loop = EventLoop::<()>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    event_loop
        .handle()
        .insert_source(Generic::new(reader), |_, ()| Err(Failed))
        .expect("inserted");
    let failed = event_loop.dispatch(Some(Duration::ZERO), &mut ());
    let Err(Error::Source(error)) = failed else {
        panic!("not the source's failure: {failed:?}");
    };
    assert_eq!(error.downcast_ref::<Failed>(), Some(&Failed));
    assert_eq!(error.to_string(), "the callback failed");
    let failed = Error::Source(error);
    let said = std::error::Error::source(&failed).map(ToString::to_string);
    assert_eq!(
        (failed.to_string(), said.as_deref()),
        (
            "an event source failed".to_owned(),
            Some("the callback failed")
        )
    );
}

/// Verifies: REQ-OBSERVE-392. Technique: state-transition. Oracle:
/// specification.
///
/// The wake is told first: after a wait a descriptor ended, before its
/// callback, as having events; after a wait its timeout ended with
/// nothing, as having none; and not at all by a loop that has ended,
/// which waits for nothing.
#[test]
fn a_wake_is_told_after_the_wait_and_before_every_callback() {
    let mut event_loop = EventLoop::<Vec<&str>>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    let file = File::from(reader.try_clone().expect("a second descriptor"));
    event_loop
        .handle()
        .insert_source(Readable::new(reader), move |_, said: &mut Vec<&str>| {
            (&file).read_exact(&mut [0])?;
            said.push("read");
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut said = Vec::new();
    let woken =
        |said: &mut Vec<&str>, ready: bool| said.push(if ready { "woken" } else { "nothing" });
    event_loop
        .dispatch_woken(Some(Duration::ZERO), &mut said, woken)
        .expect("dispatched");
    assert_eq!(said, ["nothing"]);
    writer.write_all(b"x").expect("written");
    event_loop
        .dispatch_woken(Some(Timeout::Answer.duration()), &mut said, woken)
        .expect("dispatched");
    assert_eq!(said, ["nothing", "woken", "read"]);
    // The pipe's writer gone, its reader is ready with nothing to read:
    // the callback fails the dispatch, and the loop ends.
    drop(writer);
    assert!(matches!(
        event_loop.dispatch_woken(Some(Timeout::Answer.duration()), &mut said, woken),
        Err(Error::Source(_))
    ));
    assert_eq!(said, ["nothing", "woken", "read", "woken"]);
    said.clear();
    assert!(matches!(
        event_loop.dispatch_woken(None, &mut said, woken),
        Err(Error::Ended)
    ));
    assert_eq!(said, Vec::<&str>::new());
}

/// Verifies: decision 0149 §4, its amendment of 2026-12-23 (a failed
/// dispatch ends the loop). Technique: state-transition, every event --
/// a dispatch, an insertion, a removal -- in the state after a failure.
/// Oracle: specification.
#[test]
fn a_failed_dispatch_ends_the_loop_and_the_timer_due_in_it_never_fires() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let failing = handle
        .insert_source(Generic::new(reader), |_, _| Err(Failed))
        .expect("inserted");
    // Due in the same dispatch: the descriptors come first, and fail it.
    handle
        .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
            *fired += 1;
            TimeoutAction::Drop
        })
        .expect("inserted");
    let mut fired = 0;
    assert!(matches!(
        event_loop.dispatch(Some(Duration::ZERO), &mut fired),
        Err(Error::Source(_))
    ));
    // Ended: refused at once -- a dispatch that waited for ever would not
    // return -- and so the timer due in the failed one never fires.
    assert!(matches!(
        event_loop.dispatch(None, &mut fired),
        Err(Error::Ended)
    ));
    assert_eq!(fired, 0);
    assert!(matches!(handle.remove(failing), Err(Error::Ended)));
    let refused = handle.insert_source(Timer::from_duration(Duration::ZERO), |_, _| {
        TimeoutAction::Drop
    });
    assert!(matches!(refused, Err(Error::Ended)));
}

/// Verifies: decision 0149 §4, its amendment of 2026-12-23. Technique:
/// state-transition, a dispatch a panic unwound through. Oracle:
/// specification.
#[test]
fn a_dispatch_a_panic_unwound_through_ends_the_loop() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    handle
        .insert_source(Generic::<_, Failed>::new(reader), |_, _| {
            panic!("the callback's own panic")
        })
        .expect("inserted");
    handle
        .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
            *fired += 1;
            TimeoutAction::Drop
        })
        .expect("inserted");
    let mut fired = 0;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        event_loop.dispatch(Some(Duration::ZERO), &mut fired)
    }));
    assert!(unwound.is_err());
    assert!(matches!(
        event_loop.dispatch(None, &mut fired),
        Err(Error::Ended)
    ));
    assert_eq!(fired, 0);
    assert!(matches!(
        handle.insert_source(Timer::from_duration(Duration::ZERO), |_, _| {
            TimeoutAction::Drop
        }),
        Err(Error::Ended)
    ));
}

/// Verifies: decision 0149 §4, its amendment of 2026-12-23 (a loop
/// dropped drops its sources). Technique: scenario, a callback that holds
/// a handle of its own loop -- as the compositor's do. Oracle: observation,
/// the kernel's word that the source's descriptor is closed.
#[test]
fn a_loop_dropped_with_a_handle_in_a_callback_drops_its_sources_and_ends_its_handles() {
    let event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, mut writer) = pipe();
    let inner = handle.clone();
    handle
        .insert_source(Generic::<_, Failed>::new(reader), move |_, _| {
            let _held = &inner;
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    drop(event_loop);
    // The source dropped, the pipe's reading end with it.
    assert_eq!(
        writer.write_all(b"x").map_err(|error| error.kind()),
        Err(io::ErrorKind::BrokenPipe)
    );
    assert_eq!(format!("{handle:?}"), "LoopHandle { sources: 0, .. }");
    let refused = handle.insert_source(Timer::from_duration(Duration::ZERO), |_, _| {
        TimeoutAction::Drop
    });
    assert!(matches!(refused, Err(Error::Ended)));
}

/// Verifies: decision 0149 §4. Technique: state-transition, a removal
/// from the source's own callback, and of a token in every later state.
/// Oracle: specification.
#[test]
fn a_callback_cannot_take_its_own_source_out_but_by_what_it_returns() {
    let mut event_loop = EventLoop::<Vec<String>>::new().expect("a loop");
    let handle = event_loop.handle();
    let token: Rc<RefCell<Option<_>>> = Rc::new(RefCell::new(None));
    let own = Rc::clone(&token);
    let inner = handle.clone();
    let inserted = handle
        .insert_source(Timer::from_duration(Duration::ZERO), move |_, said| {
            let own = own.borrow().expect("its token");
            let busy = matches!(inner.remove(own), Err(Error::Busy));
            said.push(if busy { "busy" } else { "not busy" }.to_owned());
            TimeoutAction::Drop
        })
        .expect("inserted");
    *token.borrow_mut() = Some(inserted);
    let mut said = Vec::new();
    look(&mut event_loop, &mut said);
    assert_eq!(said, ["busy"]);
    // Gone, its token is stale -- and stays so when its place is taken.
    assert!(matches!(handle.remove(inserted), Err(Error::Stale)));
    let next = handle
        .insert_source(Timer::from_duration(Duration::MAX), |_, _| {
            TimeoutAction::Drop
        })
        .expect("inserted");
    assert_ne!(next, inserted);
    assert!(matches!(handle.remove(inserted), Err(Error::Stale)));
    handle.remove(next).expect("the new one is its place's");
}

/// Verifies: decision 0149 §4, its amendment of 2026-12-23 (a token names
/// one source for good). Technique: boundary, the last generation of a
/// place and the one past it. Oracle: specification.
#[test]
fn a_token_kept_while_its_place_served_every_generation_names_no_later_source() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let never = || Timer::from_duration(Duration::MAX);
    let old = handle
        .insert_source(never(), |_, _| TimeoutAction::Drop)
        .expect("inserted");
    handle.remove(old).expect("removed");
    // The place serves its other 65,535 generations.
    for _ in 1..=u16::MAX {
        let token = handle
            .insert_source(never(), |_, _| TimeoutAction::Drop)
            .expect("inserted");
        assert_ne!(token, old);
        handle.remove(token).expect("removed");
    }
    // One more: not the place of the first again, so the first's token
    // names nothing.
    let innocent = handle
        .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
            *fired += 1;
            TimeoutAction::Drop
        })
        .expect("inserted");
    assert_ne!(innocent, old);
    assert!(matches!(handle.remove(old), Err(Error::Stale)));
    let mut fired = 0;
    look(&mut event_loop, &mut fired);
    assert_eq!(fired, 1);
}

/// Verifies: decision 0149 §4 (read interest alone, level-triggered).
/// Technique: boundary, one ready descriptor more than one wait takes in
/// (32). Oracle: specification, epoll(7)'s level triggering: a descriptor
/// left over is told at the next wait.
#[test]
fn more_ready_descriptors_than_one_wait_takes_are_each_told_by_the_next() {
    let mut event_loop = EventLoop::<Vec<usize>>::new().expect("a loop");
    let mut writers = Vec::new();
    for number in 0..33 {
        let (reader, mut writer) = pipe();
        writer.write_all(b"x").expect("written");
        writers.push(writer);
        event_loop
            .handle()
            .insert_source(
                Generic::<_, Failed>::new(reader),
                move |_, told: &mut Vec<usize>| {
                    told.push(number);
                    Ok(PostAction::Continue)
                },
            )
            .expect("inserted");
    }
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    assert_eq!(told.len(), 32, "{told:?}");
    look(&mut event_loop, &mut told);
    let mut each: Vec<usize> = told.clone();
    each.sort_unstable();
    each.dedup();
    assert_eq!(each, (0..33).collect::<Vec<_>>(), "{told:?}");
}

/// Verifies: REQ-SERVING-8 (a run ends after the dispatch its stop was
/// asked in). Technique: boundary -- the stop asked by the 65th ready
/// descriptor, behind 64 that stay ready: two waits' share and one more.
/// Oracle: specification, `epoll_wait(2)`: the ready descriptors are handed
/// round-robin, those told queued again behind the rest, so the stop's turn
/// comes at the third wait, as `dispatches_to_hand` reckons for 65 sources'
/// descriptors -- where a run was once held to one turn (archreview-r133).
#[test]
fn a_run_behind_64_ready_descriptors_ends_within_the_dispatches_it_takes_to_hand_them() {
    let mut event_loop = EventLoop::<Vec<usize>>::new().expect("a loop");
    let handle = event_loop.handle();
    let mut writers = Vec::new();
    for number in 0..64 {
        let (reader, mut writer) = pipe();
        writer.write_all(b"x").expect("written");
        writers.push(writer);
        handle
            .insert_source(
                Generic::<_, Failed>::new(reader),
                move |_, told: &mut Vec<usize>| {
                    told.push(number);
                    Ok(PostAction::Continue)
                },
            )
            .expect("inserted");
    }
    let stopping = event_loop.stop();
    let (ping, stopper) = atomos_event_loop::make_ping().expect("a ping");
    handle
        .insert_source(stopper, move |(), told: &mut Vec<usize>| {
            told.push(64);
            stopping.stop();
        })
        .expect("inserted");
    ping.ping();
    let mut told = Vec::new();
    let mut turns = 0;
    event_loop
        .run(&mut told, |_| {
            turns += 1;
            Some(Duration::ZERO)
        })
        .expect("ran");
    assert_eq!(turns, 3);
    assert_eq!(turns, atomos_event_loop::dispatches_to_hand(65));
    assert_eq!(told.iter().filter(|&&number| number == 64).count(), 1);
    let mut each = told.clone();
    each.sort_unstable();
    each.dedup();
    assert_eq!(each, (0..=64).collect::<Vec<_>>(), "{told:?}");
}

#[test]
fn a_removed_source_is_dropped_and_told_nothing_more() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let handle = event_loop.handle();
    let token = handle
        .insert_source(Readable::new(reader), |_, told| {
            *told += 1;
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
    handle.remove(token).expect("removed");
    assert_eq!(format!("{handle:?}"), "LoopHandle { sources: 0, .. }");
    // Dropped with what it held: the pipe's reading end is closed.
    assert_eq!(
        writer.write_all(b"x").map_err(|error| error.kind()),
        Err(io::ErrorKind::BrokenPipe)
    );
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
    assert!(matches!(handle.remove(token), Err(Error::Stale)));
}

/// A timer and a descriptor as one source, the timer registered first.
struct Timed {
    timer: Timer,
    file: Readable<File>,
}

impl EventSource for Timed {
    type Event = ();
    type Ret = ();
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(()),
    {
        self.timer.process_events(readiness, token, |_| {
            callback(());
            TimeoutAction::Drop
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.timer.register(poll, tokens)?;
        self.file.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.timer.unregister(poll)?;
        self.file.unregister(poll)
    }
}

#[test]
fn what_a_refused_source_registered_first_is_never_taken_for_the_next_one_s() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let directory = tempfile::tempdir().expect("a directory");
    let file = File::create(directory.path().join("file")).expect("a file");
    // The timer is in the heap before the kernel refuses the file.
    let refused = handle.insert_source(
        Timed {
            timer: Timer::from_duration(Duration::ZERO),
            file: Readable::new(file),
        },
        |(), told: &mut u32| *told += 1,
    );
    assert!(matches!(refused, Err(Error::Kernel { .. })));
    // The next source takes the same place, its first part waiting on an
    // empty pipe: nothing is ready, and nothing is told.
    let (reader, _writer) = pipe();
    handle
        .insert_source(Readable::new(reader), |_, told: &mut u32| {
            *told += 10;
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
}

/// A descriptor kept by the test beside a file the kernel refuses: the
/// descriptor's registration outlives the refused source.
struct Outlived {
    kept: Rc<RefCell<Readable<OwnedFd>>>,
    file: Readable<File>,
}

impl EventSource for Outlived {
    type Event = ();
    type Ret = ();
    type Error = io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(()),
    {
        self.kept
            .borrow_mut()
            .process_events(readiness, token, |_| {
                callback(());
                Ok(PostAction::Continue)
            })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.kept.borrow_mut().register(poll, tokens)?;
        self.file.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.kept.borrow_mut().unregister(poll)?;
        self.file.unregister(poll)
    }
}

#[test]
fn a_refused_source_s_place_is_taken_by_the_next_one_in_a_new_generation() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let directory = tempfile::tempdir().expect("a directory");
    let file = File::create(directory.path().join("file")).expect("a file");
    // A readable descriptor, still registered under the refused source's
    // first token after the kernel refused its file.
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let kept = Rc::new(RefCell::new(Readable::new(reader)));
    let refused = handle.insert_source(
        Outlived {
            kept: Rc::clone(&kept),
            file: Readable::new(file),
        },
        |(), told: &mut u32| *told += 1,
    );
    assert!(matches!(refused, Err(Error::Kernel { .. })));
    // The next source in the same place: its first part's token is not the
    // refused one's, so the kept descriptor's events are no one's.
    let (empty, _empty_writer) = pipe();
    handle
        .insert_source(Readable::new(empty), |_, told: &mut u32| {
            *told += 10;
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
    drop(kept);
}

/// A source of two descriptors, as the compositor's socket is of a socket
/// and a timer: each event handed to both parts, each telling its own by
/// its token.
struct Pair {
    first: Readable<OwnedFd>,
    second: Readable<OwnedFd>,
    /// What the first part asks of the loop: where it asks to be
    /// registered again, it pauses itself first.
    first_asks: PostAction,
    /// Fails its next registration or unregistration.
    refuse: Rc<RefCell<bool>>,
}

impl EventSource for Pair {
    type Event = &'static str;
    type Ret = ();
    type Error = io::Error;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(&'static str),
    {
        let mut first = false;
        self.first.process_events(readiness, token, |_| {
            first = true;
            Ok(PostAction::Continue)
        })?;
        if first {
            callback("first");
            if self.first_asks == PostAction::Reregister {
                self.first.pause();
            }
            return Ok(self.first_asks);
        }
        self.second.process_events(readiness, token, |_| {
            callback("second");
            Ok(PostAction::Continue)
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.first.register(poll, tokens)?;
        self.second.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        if self.refuse.replace(false) {
            return Err(Error::Exhausted { what: "test" });
        }
        self.first.reregister(poll, tokens)?;
        self.second.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        if self.refuse.replace(false) {
            return Err(Error::Exhausted { what: "test" });
        }
        self.first.unregister(poll)?;
        self.second.unregister(poll)
    }
}

/// A pair of readable descriptors in a loop, the first registered first:
/// the loop, the switch that refuses its next registration, and the pipes'
/// writing ends.
fn pair(first_asks: PostAction) -> (EventLoop<Vec<&'static str>>, Rc<RefCell<bool>>, [File; 2]) {
    let event_loop = EventLoop::new().expect("a loop");
    let (first, mut first_writer) = pipe();
    let (second, mut second_writer) = pipe();
    first_writer.write_all(b"x").expect("written");
    second_writer.write_all(b"x").expect("written");
    let refuse = Rc::new(RefCell::new(false));
    let source = Pair {
        first: Readable::new(first),
        second: Readable::new(second),
        first_asks,
        refuse: Rc::clone(&refuse),
    };
    insert(&event_loop.handle(), source);
    (event_loop, refuse, [first_writer, second_writer])
}

fn insert(handle: &LoopHandle<Vec<&'static str>>, source: Pair) {
    handle
        .insert_source(source, |part, told: &mut Vec<&'static str>| {
            told.push(part);
        })
        .expect("inserted");
}

#[test]
fn a_source_registered_again_is_told_by_what_it_now_waits_for() {
    let (mut event_loop, _refuse, _writers) = pair(PostAction::Reregister);
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    // The first part paused itself: from the next wait on, only the second.
    look(&mut event_loop, &mut told);
    assert_eq!(told, ["first", "second", "second"]);
}

#[test]
fn a_source_that_leaves_the_loop_is_told_nothing_more_in_the_same_dispatch() {
    let (mut event_loop, _refuse, _writers) = pair(PostAction::Remove);
    let mut told = Vec::new();
    // The second part's event of the same wait is passed over.
    look(&mut event_loop, &mut told);
    look(&mut event_loop, &mut told);
    assert_eq!(told, ["first"]);
}

#[test]
fn what_a_source_asks_after_its_events_fails_with_is_the_dispatch_s_error() {
    for asks in [PostAction::Reregister, PostAction::Remove] {
        let (mut event_loop, refuse, _writers) = pair(asks);
        *refuse.borrow_mut() = true;
        let failed = event_loop.dispatch(Some(Duration::ZERO), &mut Vec::new());
        assert!(
            matches!(failed, Err(Error::Exhausted { what: "test" })),
            "{failed:?}"
        );
    }
}

/// Verifies: REQ-SERVING-8. Technique: state-transition. Oracle: specification.
///
/// A run turns until a callback asks its stop, ending after the dispatch it
/// was asked in; its turn runs before each dispatch and says how long that
/// one waits; a stop the turn asks ends the run before a dispatch; and a
/// stop asked before a run began is forgotten as it begins.
#[test]
fn a_run_turns_until_a_stop_is_asked_and_its_turn_comes_before_each_dispatch() {
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let stop = event_loop.stop();
    let (ping, source) = atomos_event_loop::make_ping().expect("a ping");
    let stopping = stop.clone();
    event_loop
        .handle()
        .insert_source(source, move |(), told: &mut Vec<&'static str>| {
            told.push("pinged");
            if told.iter().filter(|&&told| told == "pinged").count() == 2 {
                stopping.stop();
            }
        })
        .expect("inserted");
    // Asked before the run: forgotten.
    stop.stop();
    assert!(stop.asked());
    let mut told = Vec::new();
    event_loop
        .run(&mut told, |told| {
            told.push("turn");
            ping.ping();
            Some(Timeout::Answer.duration())
        })
        .expect("ran");
    assert_eq!(told, ["turn", "pinged", "turn", "pinged"]);
    assert!(stop.asked());
    // Asked by the turn itself: no dispatch after it.
    let mut told = Vec::new();
    let asking = event_loop.stop();
    event_loop
        .run(&mut told, |told| {
            told.push("turn");
            asking.stop();
            None
        })
        .expect("ran");
    assert_eq!(told, ["turn"]);
}

/// Verifies: REQ-SERVING-8. Technique: state-transition. Oracle: specification.
///
/// A run whose dispatch fails ends with the failure, and the loop with it.
#[test]
fn a_run_whose_dispatch_fails_returns_the_failure() {
    let mut event_loop = EventLoop::<()>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    event_loop
        .handle()
        .insert_source(Generic::new(reader), |_, ()| Err(Failed))
        .expect("inserted");
    let ran = event_loop.run(&mut (), |()| None);
    assert!(matches!(ran, Err(Error::Source(_))), "{ran:?}");
    assert!(matches!(
        event_loop.run(&mut (), |()| None),
        Err(Error::Ended)
    ));
}

/// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle: specification.
///
/// A source registered again from outside its callback: done where it is
/// in the loop, refused where it is gone, or from its own callback, or once
/// the loop ended.
#[test]
fn a_source_is_registered_again_from_outside_its_callback() {
    let mut event_loop = EventLoop::<Option<Result<(), Error>>>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, mut writer) = pipe();
    let token = handle
        .insert_source(Readable::new(reader), |_, _| Ok(PostAction::Continue))
        .expect("inserted");
    handle.update(token).expect("registered again");
    writer.write_all(b"x").expect("written");
    // From its own callback: busy.
    let (other, mut other_writer) = pipe();
    let inner = event_loop.handle();
    let own: Rc<RefCell<Option<atomos_event_loop::RegistrationToken>>> = Rc::default();
    let asking = Rc::clone(&own);
    let token_of_other = handle
        .insert_source(
            Readable::new(other),
            move |_, answer: &mut Option<Result<(), Error>>| {
                let token = asking.borrow().expect("its token");
                *answer = Some(inner.update(token));
                Ok(PostAction::Remove)
            },
        )
        .expect("inserted");
    *own.borrow_mut() = Some(token_of_other);
    other_writer.write_all(b"x").expect("written");
    let mut answer = None;
    event_loop
        .dispatch(Some(Duration::ZERO), &mut answer)
        .expect("dispatched");
    assert!(matches!(answer, Some(Err(Error::Busy))), "{answer:?}");
    // Gone: stale.
    assert!(matches!(handle.update(token_of_other), Err(Error::Stale)));
    handle.remove(token).expect("removed");
    assert!(matches!(handle.update(token), Err(Error::Stale)));
    drop(event_loop);
    assert!(matches!(handle.update(token), Err(Error::Ended)));
}

/// What a [`Holding`] says before each wait: whether it holds events of
/// its own, or that it cannot be asked (`None`) -- the test's switch.
type Holds = Rc<Cell<Option<bool>>>;

/// A descriptor that may hold events of its own, as a reader holds what it
/// took in with something else: asked before each wait (`ASKED`), or never.
struct Holding<const ASKED: bool> {
    descriptor: Readable<OwnedFd>,
    holds: Holds,
}

impl<const ASKED: bool> EventSource for Holding<ASKED> {
    type Event = Readiness;
    type Ret = io::Result<PostAction>;
    type Error = io::Error;

    const ASKED_BEFORE_SLEEP: bool = ASKED;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        callback: F,
    ) -> io::Result<PostAction>
    where
        F: FnMut(Readiness) -> io::Result<PostAction>,
    {
        self.descriptor.process_events(readiness, token, callback)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.descriptor.unregister(poll)
    }

    fn before_sleep(&mut self) -> Result<bool, Error> {
        self.holds.get().ok_or(Error::Busy)
    }
}

/// What a [`Holding`]'s callback was handed, each time, and what it asks
/// of the loop next.
#[derive(Debug, Default)]
struct Told {
    handed: Vec<Readiness>,
    then: Option<PostAction>,
}

/// A [`Holding`] over `descriptor`, waited for as `interest` says, in a
/// loop that keeps what its callback is handed: the loop and the switch of
/// what it holds.
fn holding<const ASKED: bool>(descriptor: OwnedFd, interest: Interest) -> (EventLoop<Told>, Holds) {
    let event_loop = EventLoop::new().expect("a loop");
    let holds = Rc::new(Cell::new(Some(false)));
    event_loop
        .handle()
        .insert_source(
            Holding::<ASKED> {
                descriptor: Readable::with_interest(descriptor, interest),
                holds: Rc::clone(&holds),
            },
            |readiness, told: &mut Told| {
                told.handed.push(readiness);
                Ok(told.then.take().unwrap_or(PostAction::Continue))
            },
        )
        .expect("inserted");
    (event_loop, holds)
}

/// The test's patience as a timer of the loop, which marks its end in
/// `told`: a dispatch without a bound that returns at it waited.
fn patience(event_loop: &EventLoop<Told>) {
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Timeout::Answer.duration()),
            |_, told: &mut Told| {
                told.handed.push(Readiness::EMPTY);
                TimeoutAction::Drop
            },
        )
        .expect("the patience's timer");
}

const READABLE: Readiness = Readiness {
    readable: true,
    writable: false,
    hung_up: false,
};

/// Verifies: decision 0149, its amendment of 2026-12-29 (a source asked
/// before each wait); REQ-BUS-155. Technique: state-transition -- holding
/// nothing, holding while its descriptor is writable, holding while it is
/// readable too, gone. Oracle: specification.
#[test]
fn a_source_that_holds_events_is_told_them_once_with_what_the_wait_found() {
    let (here, mut there) = UnixStream::pair().expect("a pair");
    let (mut event_loop, holds) = holding::<true>(here.into(), Interest::BOTH);
    let mut told = Told::default();
    // Holding nothing, and writable alone: told what the wait found.
    look(&mut event_loop, &mut told);
    assert_eq!(
        told.handed,
        [Readiness {
            readable: false,
            writable: true,
            hung_up: false
        }]
    );
    // Held: told readable, and writable as the wait found it -- once,
    // though the wait brought its token too.
    holds.set(Some(true));
    told.handed.clear();
    look(&mut event_loop, &mut told);
    let both = Readiness {
        readable: true,
        writable: true,
        hung_up: false,
    };
    assert_eq!(told.handed, [both], "what the source held was slept over");
    there.write_all(b"x").expect("written");
    told.handed.clear();
    look(&mut event_loop, &mut told);
    assert_eq!(told.handed, [both], "held and readable, told once");
    // Gone from the loop by what it asked: asked no more, and the dispatch
    // goes on.
    told.then = Some(PostAction::Remove);
    told.handed.clear();
    look(&mut event_loop, &mut told);
    look(&mut event_loop, &mut told);
    assert_eq!(told.handed, [both]);
    assert_eq!(
        format!("{:?}", event_loop.handle()),
        "LoopHandle { sources: 0, .. }"
    );
}

/// Verifies: decision 0149, its amendment of 2026-12-29 (a source's
/// descriptor quiet but its events held); REQ-BUS-155. Technique:
/// state-transition. Oracle: specification.
///
/// "Without a wait" is told apart from a wait by no clock: the dispatch
/// has no bound, and beside it the patience's timer, which a wait would
/// end at.
#[test]
fn a_source_that_holds_events_while_its_descriptor_is_quiet_is_told_them_readable() {
    let (reader, _writer) = pipe();
    let (mut event_loop, holds) = holding::<true>(reader, Interest::READ);
    holds.set(Some(true));
    patience(&event_loop);
    let mut told = Told::default();
    event_loop.dispatch(None, &mut told).expect("a turn");
    assert_eq!(
        told.handed,
        [READABLE],
        "what the source held was slept over"
    );
}

/// Verifies: decision 0149, its amendment of 2026-12-29 (only the sources
/// that ask are asked, so that a loop pays for the few). Technique:
/// partition, a source that does not ask holding all the same, and one
/// that says nothing of it. Oracle: specification.
#[test]
fn a_source_that_does_not_ask_is_not_asked() {
    let (reader, _writer) = pipe();
    let (mut event_loop, holds) = holding::<false>(reader, Interest::READ);
    holds.set(Some(true));
    let mut told = Told::default();
    look(&mut event_loop, &mut told);
    assert_eq!(told.handed, []);
    // A source that says nothing of holding holds nothing, were it asked.
    let (reader, _writer) = pipe();
    let mut quiet = Readable::new(reader);
    assert!(matches!(quiet.before_sleep(), Ok(false)));
}

/// Verifies: decision 0149, its amendment of 2026-12-29 (what asking a
/// source failed with ends the dispatch before its wait, and the loop).
/// Technique: fault-injection. Oracle: specification.
#[test]
fn a_source_that_cannot_be_asked_ends_the_dispatch_before_its_wait() {
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let (mut event_loop, holds) = holding::<true>(reader, Interest::READ);
    holds.set(None);
    let mut told = Told::default();
    let asked = event_loop.dispatch(Some(Timeout::Answer.duration()), &mut told);
    assert!(matches!(asked, Err(Error::Busy)), "{asked:?}");
    assert_eq!(told.handed, [], "nothing dispatched");
    assert!(matches!(
        event_loop.dispatch(Some(Duration::ZERO), &mut told),
        Err(Error::Ended)
    ));
}
