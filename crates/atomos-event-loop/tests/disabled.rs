// SPDX-License-Identifier: Apache-2.0

//! A source disabled and enabled again (`LoopHandle::disable`, `enable`):
//! while disabled it is out of the polling -- handed no event, asked
//! nothing before a wait, and left out by an update --, and enabled it is
//! registered again as it is then; a source disabled already, or not
//! disabled, is left as it is, one answer whatever its kind.

mod common;

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    Error, EventLoop, EventSource, Generic, Poll, PostAction, Readiness, RegistrationToken,
    TimeoutAction, Timer, Token, TokenFactory,
};

use common::{Failed, look};

/// A pipe whose reading end is readable: the end, and the writing end that
/// keeps it open.
fn written() -> (OwnedFd, File) {
    let (reader, writer) = io::pipe().expect("a pipe");
    let mut writer = File::from(OwnedFd::from(writer));
    writer.write_all(b"x").expect("written");
    (reader.into(), writer)
}

/// Verifies: decision 0149, its amendment of 2026-12-23 (`disable` and
/// `enable` for a listener that rests); archreview-r156's finding (c): an
/// update of a disabled source registered it again and handed it its
/// event. Technique: state-transition, as a broker rests its listening
/// socket while connections wait for their verdict -- disabled, something
/// coming to read, an update as a close frees room, enabled --, a pipe
/// standing for the socket. Oracle: specification.
#[test]
fn a_rested_source_is_told_what_came_once_it_is_enabled_and_not_before() {
    let (reader, mut writer) = io::pipe().expect("a pipe");
    let mut reading = File::from(OwnedFd::from(reader.try_clone().expect("its end again")));
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let handle = event_loop.handle();
    let token = handle
        .insert_source(
            Generic::<OwnedFd, io::Error>::new(reader.into()),
            move |_, told: &mut Vec<&'static str>| {
                reading.read_exact(&mut [0])?;
                told.push("read");
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    handle.disable(token).expect("rested");
    handle
        .disable(token)
        .expect("rested already: left as it is");
    writer.write_all(b"x").expect("written");
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    assert_eq!(told, Vec::<&str>::new(), "a disabled source was told");
    handle
        .update(token)
        .expect("an update of a disabled source");
    look(&mut event_loop, &mut told);
    assert_eq!(told, Vec::<&str>::new(), "an update ended the rest");
    handle.enable(token).expect("enabled");
    handle
        .enable(token)
        .expect("enabled already: left as it is");
    look(&mut event_loop, &mut told);
    look(&mut event_loop, &mut told);
    assert_eq!(told, ["read"]);
}

/// Verifies: decision 0149, its amendment of 2026-12-23; archreview-r156's
/// finding (c): `enable` answered `EEXIST` for a descriptor's source and
/// nothing for a timer's. Technique: partition by the kind of source -- a
/// descriptor, a ping, a timer --, each enabled though never disabled,
/// then disabled and enabled. Oracle: specification: each is told once,
/// as it would be had it never been enabled.
#[test]
fn enabling_a_source_answers_alike_whatever_its_kind() {
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, _writer) = written();
    let descriptor = handle
        .insert_source(
            Generic::<_, Failed>::new(reader),
            |_, told: &mut Vec<&'static str>| {
                told.push("descriptor");
                Ok(PostAction::Remove)
            },
        )
        .expect("inserted");
    let (ping, source) = atomos_event_loop::make_ping().expect("a ping");
    let pinged = handle
        .insert_source(source, |(), told: &mut Vec<&'static str>| {
            told.push("ping");
        })
        .expect("inserted");
    let timer = handle
        .insert_source(
            Timer::from_duration(Duration::ZERO),
            |_, told: &mut Vec<&'static str>| {
                told.push("timer");
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    ping.ping();
    for token in [descriptor, pinged, timer] {
        handle.enable(token).expect("not disabled: left as it is");
        handle.disable(token).expect("disabled");
        handle.enable(token).expect("enabled");
        handle.enable(token).expect("not disabled: left as it is");
    }
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    look(&mut event_loop, &mut told);
    told.sort_unstable();
    assert_eq!(told, ["descriptor", "ping", "timer"]);
}

/// A source over a descriptor that tells its callback of every event the
/// loop hands it, its token unchecked: what it is told is the loop's
/// choice alone.
struct Trusting {
    descriptor: Generic<OwnedFd, Failed>,
}

impl EventSource for Trusting {
    type Event = ();
    type Ret = ();
    type Error = Failed;

    fn process_events<F>(
        &mut self,
        _readiness: Readiness,
        _token: Token,
        mut callback: F,
    ) -> Result<PostAction, Failed>
    where
        F: FnMut(()),
    {
        callback(());
        Ok(PostAction::Continue)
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
}

/// Verifies: decision 0149 §4 as REQ-SERVING-9 says it of a removed
/// source: a source an earlier callback of the same dispatch disabled is
/// not told the event the wait found for it -- by the loop, whether the
/// source checks its tokens or not --; enabled, it is told at the next.
/// Technique: state-transition within one dispatch. Oracle: specification.
#[test]
fn a_source_disabled_by_an_earlier_callback_of_the_dispatch_is_not_told_its_event() {
    let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
    let handle = event_loop.handle();
    let later: Rc<Cell<Option<RegistrationToken>>> = Rc::default();
    let disabling = Rc::clone(&later);
    let inner = handle.clone();
    let (first, _first_writer) = written();
    let (second, _second_writer) = written();
    handle
        .insert_source(
            Generic::<_, Failed>::new(first),
            move |_, told: &mut Vec<&'static str>| {
                let token = disabling.get().expect("the later source's token");
                inner.disable(token).expect("disabled");
                told.push("first");
                Ok(PostAction::Remove)
            },
        )
        .expect("inserted");
    let token = handle
        .insert_source(
            Trusting {
                descriptor: Generic::new(second),
            },
            |(), told: &mut Vec<&'static str>| told.push("second"),
        )
        .expect("inserted");
    later.set(Some(token));
    let mut told = Vec::new();
    look(&mut event_loop, &mut told);
    assert_eq!(told, ["first"]);
    handle.enable(token).expect("enabled");
    look(&mut event_loop, &mut told);
    assert_eq!(told, ["first", "second"]);
}

/// A source that holds events of its own whenever it is asked before a
/// wait, over a descriptor: how often it was asked, and how often it left
/// the polling.
struct Rested {
    descriptor: Generic<OwnedFd, Failed>,
    asked: Rc<Cell<u32>>,
    unregistered: Rc<Cell<u32>>,
}

impl EventSource for Rested {
    type Event = ();
    type Ret = ();
    type Error = Failed;

    const ASKED_BEFORE_SLEEP: bool = true;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Failed>
    where
        F: FnMut(()),
    {
        self.descriptor.process_events(readiness, token, |_| {
            callback(());
            Ok(PostAction::Continue)
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.unregistered.set(self.unregistered.get() + 1);
        self.descriptor.unregister(poll)
    }

    fn before_sleep(&mut self) -> Result<bool, Error> {
        self.asked.set(self.asked.get() + 1);
        Ok(true)
    }
}

/// Verifies: decision 0149, its amendment of 2026-12-29 (a source asked
/// before each wait), for a disabled one: it is not asked, as its events
/// would be handed to no part; enabled, it is asked and told at once; and
/// removed while disabled, it leaves the polling once, not twice.
/// Technique: state-transition. Oracle: specification.
#[test]
fn a_disabled_source_is_not_asked_before_a_wait_and_leaves_the_polling_once() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (reader, _writer) = io::pipe().expect("a pipe");
    let asked = Rc::new(Cell::new(0));
    let unregistered = Rc::new(Cell::new(0));
    let token = handle
        .insert_source(
            Rested {
                descriptor: Generic::new(reader.into()),
                asked: Rc::clone(&asked),
                unregistered: Rc::clone(&unregistered),
            },
            |(), told: &mut u32| *told += 1,
        )
        .expect("inserted");
    handle.disable(token).expect("disabled");
    let mut told = 0;
    look(&mut event_loop, &mut told);
    assert_eq!((asked.get(), told), (0, 0), "a disabled source was asked");
    handle.enable(token).expect("enabled");
    look(&mut event_loop, &mut told);
    assert_eq!((asked.get(), told), (1, 1));
    unregistered.set(0);
    handle.disable(token).expect("disabled");
    handle.remove(token).expect("removed");
    assert_eq!(unregistered.get(), 1, "out of the polling once");
    assert!(matches!(handle.enable(token), Err(Error::Stale)));
}

/// A source of two descriptors whose second registration the test refuses
/// at its switch, after the first was made.
struct Halves {
    first: Generic<OwnedFd, Failed>,
    second: Generic<OwnedFd, Failed>,
    refuse: Rc<Cell<bool>>,
}

impl EventSource for Halves {
    type Event = ();
    type Ret = ();
    type Error = Failed;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Failed>
    where
        F: FnMut(()),
    {
        let mut told = |_: Readiness| -> Result<PostAction, Failed> {
            callback(());
            Ok(PostAction::Continue)
        };
        self.first.process_events(readiness, token, &mut told)?;
        self.second.process_events(readiness, token, &mut told)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.first.register(poll, tokens)?;
        if self.refuse.replace(false) {
            return Err(Error::Exhausted { what: "test" });
        }
        self.second.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.first.unregister(poll)?;
        self.second.unregister(poll)
    }
}

/// Verifies: decision 0149 §4 ("every failure is returned"), for an
/// enabling refused half-way: the source is still disabled and wholly out
/// of the polling -- a part left in it would end every wait for an event
/// no callback is handed --, and enabled again once nothing refuses it.
/// Technique: fault-injection, the second part's registration refused.
/// Oracle: specification, and observation: what the wait found, as the
/// loop tells it on waking.
#[test]
fn an_enabling_refused_half_way_leaves_the_source_wholly_out_of_the_polling() {
    let mut event_loop = EventLoop::<u32>::new().expect("a loop");
    let handle = event_loop.handle();
    let (first, _first_writer) = written();
    let (second, _second_writer) = written();
    let refuse = Rc::new(Cell::new(false));
    let token = handle
        .insert_source(
            Halves {
                first: Generic::new(first),
                second: Generic::new(second),
                refuse: Rc::clone(&refuse),
            },
            |(), told: &mut u32| *told += 1,
        )
        .expect("inserted");
    handle.disable(token).expect("disabled");
    refuse.set(true);
    let refused = handle.enable(token);
    assert!(
        matches!(refused, Err(Error::Exhausted { what: "test" })),
        "{}",
        refused.map_or_else(
            |error| atomos_error::said(&error),
            |()| "enabled".to_owned()
        )
    );
    let mut told = 0;
    let mut woken = None;
    event_loop
        .dispatch_woken(Some(Duration::ZERO), &mut told, |_, ready| {
            woken = Some(ready);
        })
        .expect("dispatched");
    assert_eq!(
        (woken, told),
        (Some(false), 0),
        "a part left in the polling"
    );
    handle.enable(token).expect("enabled");
    look(&mut event_loop, &mut told);
    assert_eq!(told, 2, "each part told");
}
