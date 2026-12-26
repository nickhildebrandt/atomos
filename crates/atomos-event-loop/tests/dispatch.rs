// SPDX-License-Identifier: Apache-2.0

//! The loop as its users drive it: sources inserted, their events handed
//! to their callbacks with the dispatch's data, and what each asks of the
//! loop afterwards carried out.

mod common;

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    Error, EventLoop, EventSource, Generic, LoopHandle, Poll, PostAction, TimeoutAction, Timer,
    Token, TokenFactory,
};
use atomos_testkit::timeout::Timeout;

use common::look;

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
        .insert_source(Generic::new(reader), move |(), bytes: &mut Vec<u8>| {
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

#[test]
fn a_failing_callback_ends_the_dispatch_with_its_error() {
    let mut event_loop = EventLoop::<()>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    event_loop
        .handle()
        .insert_source(Generic::new(reader), |(), ()| {
            Err(io::Error::other("the callback failed"))
        })
        .expect("inserted");
    let failed = event_loop.dispatch(Some(Duration::ZERO), &mut ());
    let Err(Error::Source(error)) = failed else {
        panic!("not the source's failure: {failed:?}");
    };
    assert_eq!(error.to_string(), "the callback failed");
}

#[test]
fn a_disabled_source_is_told_nothing_until_it_is_enabled_again() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let handle = event_loop.handle();
    let token = handle
        .insert_source(Generic::new(reader), |(), told| {
            *told += 1;
            Ok(PostAction::Continue)
        })
        .expect("inserted");
    let mut told = 0;
    handle.disable(token).expect("disabled");
    look(&mut event_loop, &mut told);
    assert_eq!(told, 0);
    handle.enable(token).expect("enabled");
    look(&mut event_loop, &mut told);
    assert_eq!(told, 1);
}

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
            for refused in [inner.disable(own), inner.enable(own), inner.remove(own)] {
                let busy = matches!(refused, Err(Error::Busy));
                said.push(if busy { "busy" } else { "not busy" }.to_owned());
            }
            TimeoutAction::Drop
        })
        .expect("inserted");
    *token.borrow_mut() = Some(inserted);
    let mut said = Vec::new();
    look(&mut event_loop, &mut said);
    assert_eq!(said, ["busy", "busy", "busy"]);
    // Gone, its token is stale -- and stays so when its place is taken.
    assert!(matches!(handle.disable(inserted), Err(Error::Stale)));
    let next = handle
        .insert_source(Timer::from_duration(Duration::MAX), |_, _| {
            TimeoutAction::Drop
        })
        .expect("inserted");
    assert_ne!(next, inserted);
    assert!(matches!(handle.enable(inserted), Err(Error::Stale)));
    assert!(matches!(handle.remove(inserted), Err(Error::Stale)));
    handle.disable(next).expect("the new one is its place's");
}

#[test]
fn a_removed_source_is_dropped_and_told_nothing_more() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let (reader, mut writer) = pipe();
    writer.write_all(b"x").expect("written");
    let handle = event_loop.handle();
    let token = handle
        .insert_source(Generic::new(reader), |(), told| {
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

#[test]
fn a_source_the_kernel_refuses_is_not_inserted() {
    let event_loop = EventLoop::<()>::new().expect("a loop");
    let directory = tempfile::tempdir().expect("a directory");
    let file = File::create(directory.path().join("file")).expect("a file");
    let refused = event_loop
        .handle()
        .insert_source(Generic::new(file), |(), ()| Ok(PostAction::Continue));
    assert!(matches!(
        refused,
        Err(Error::Kernel {
            call: "epoll_ctl",
            ..
        })
    ));
    assert_eq!(
        format!("{:?}", event_loop.handle()),
        "LoopHandle { sources: 0, .. }"
    );
}

/// A timer and a descriptor as one source, the timer registered first.
struct Timed {
    timer: Timer,
    file: Generic<File>,
}

impl EventSource for Timed {
    type Event = ();
    type Ret = ();

    fn process_events<F>(&mut self, token: Token, mut callback: F) -> io::Result<PostAction>
    where
        F: FnMut(()),
    {
        self.timer.process_events(token, |_| {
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
            file: Generic::new(file),
        },
        |(), told: &mut u32| *told += 1,
    );
    assert!(matches!(refused, Err(Error::Kernel { .. })));
    // The next source takes the same place, its first part waiting on an
    // empty pipe: nothing is ready, and nothing is told.
    let (reader, _writer) = pipe();
    handle
        .insert_source(Generic::new(reader), |(), told: &mut u32| {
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
    kept: Rc<RefCell<Generic<OwnedFd>>>,
    file: Generic<File>,
}

impl EventSource for Outlived {
    type Event = ();
    type Ret = ();

    fn process_events<F>(&mut self, token: Token, mut callback: F) -> io::Result<PostAction>
    where
        F: FnMut(()),
    {
        self.kept.borrow_mut().process_events(token, |()| {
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
    let kept = Rc::new(RefCell::new(Generic::new(reader)));
    let refused = handle.insert_source(
        Outlived {
            kept: Rc::clone(&kept),
            file: Generic::new(file),
        },
        |(), told: &mut u32| *told += 1,
    );
    assert!(matches!(refused, Err(Error::Kernel { .. })));
    // The next source in the same place: its first part's token is not the
    // refused one's, so the kept descriptor's events are no one's.
    let (empty, _empty_writer) = pipe();
    handle
        .insert_source(Generic::new(empty), |(), told: &mut u32| {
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
    first: Generic<OwnedFd>,
    second: Generic<OwnedFd>,
    /// What the first part asks of the loop: where it asks to be
    /// registered again, it pauses itself first.
    first_asks: PostAction,
    /// Fails its next registration or unregistration.
    refuse: Rc<RefCell<bool>>,
}

impl EventSource for Pair {
    type Event = &'static str;
    type Ret = ();

    fn process_events<F>(&mut self, token: Token, mut callback: F) -> io::Result<PostAction>
    where
        F: FnMut(&'static str),
    {
        let mut first = false;
        self.first.process_events(token, |()| {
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
        self.second.process_events(token, |()| {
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
        first: Generic::new(first),
        second: Generic::new(second),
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

/// Whether a [`Holding`] holds events now, or fails to be asked: the
/// test's switch of it.
type Holds = Rc<RefCell<Result<bool, ()>>>;

/// A descriptor that may hold events of its own, as a reader holds what it
/// took in with something else: what it holds is said before each wait.
struct Holding {
    file: Generic<OwnedFd>,
    holds: Holds,
}

impl EventSource for Holding {
    type Event = ();
    type Ret = io::Result<PostAction>;

    fn process_events<F>(&mut self, token: Token, callback: F) -> io::Result<PostAction>
    where
        F: FnMut(()) -> io::Result<PostAction>,
    {
        self.file.process_events(token, callback)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.file.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.file.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.file.unregister(poll)
    }

    fn before_sleep(&mut self) -> Result<Option<Token>, Error> {
        let holds = (*self.holds.borrow()).map_err(|()| Error::Busy)?;
        Ok(self.file.token().filter(|_| holds))
    }
}

/// A [`Holding`] in a loop that counts its callback's calls: the loop, the
/// switch of what it holds, and its pipe's writing end.
fn holding() -> (EventLoop<u32>, Holds, File) {
    let event_loop = EventLoop::new().expect("a loop");
    let (reader, writer) = pipe();
    let holds = Rc::new(RefCell::new(Ok(false)));
    event_loop
        .handle()
        .insert_source(
            Holding {
                file: Generic::new(reader),
                holds: Rc::clone(&holds),
            },
            |(), told: &mut u32| {
                *told += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    (event_loop, holds, writer)
}

/// Verifies: REQ-BUS-150. Technique: state-transition. Oracle:
/// specification.
///
/// Holding nothing and with nothing to read, the source is not told;
/// held, it is dispatched without a wait though its descriptor has nothing
/// -- a dispatch without a bound, which a wait would end only at the
/// patience's timer --; held and readable, it is told once.
#[test]
fn a_source_that_holds_events_is_dispatched_once_without_a_wait() {
    let (mut event_loop, holds, mut writer) = holding();
    let mut told = 0;
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("a turn");
    assert_eq!(told, 0, "told of nothing");
    *holds.borrow_mut() = Ok(true);
    // The patience's timer counts apart from the source's turns.
    let _patience = event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Timeout::Answer.duration()),
            |_, told: &mut u32| {
                *told += 1000;
                TimeoutAction::Drop
            },
        )
        .expect("the patience's timer");
    event_loop.dispatch(None, &mut told).expect("a turn");
    assert_eq!(told, 1, "what the source held was slept over");
    writer.write_all(b"x").expect("written");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut told)
        .expect("a turn");
    assert_eq!(told, 2, "held and readable, the source is told once");
}

/// Verifies: REQ-BUS-150. Technique: fault-injection. Oracle:
/// specification.
#[test]
fn a_source_that_cannot_be_asked_ends_the_dispatch_before_its_wait() {
    let (mut event_loop, holds, mut writer) = holding();
    writer.write_all(b"x").expect("written");
    *holds.borrow_mut() = Err(());
    let mut told = 0;
    let asked = event_loop.dispatch(Some(Timeout::Answer.duration()), &mut told);
    assert!(matches!(asked, Err(Error::Busy)), "{asked:?}");
    assert_eq!(told, 0, "nothing dispatched");
    *holds.borrow_mut() = Ok(false);
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut told)
        .expect("a turn");
    assert_eq!(told, 1);
}
