// SPDX-License-Identifier: Apache-2.0

//! The order a dispatch hands its sources' events to their callbacks, and a
//! source removed by another's callback in the same dispatch: what
//! `EventLoop::dispatch` promises (decision 0149 as amended 2026-12-26). The
//! kernel's ready list is deterministic, so each case is one run: epoll(7)
//! lists ready descriptors in the order they became ready, the timers' heap
//! orders by deadline and then by insertion. The scenarios are those the
//! architecture review of 2026-12-25 ran 200 rounds each, on develop and on
//! the loop's sound form alike (archreview-r70 R70-12).

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    Error, EventLoop, Generic, PostAction, Received, RegistrationToken, TimeoutAction, Timer,
    channel, make_ping,
};
use atomos_testkit::timeout::Timeout;

/// What each callback told, in order.
type Log = Vec<String>;

/// An order of eight, none in its own place.
const ORDER: [usize; 8] = [5, 2, 7, 0, 3, 6, 1, 4];

/// What one dispatch that waits for nothing told.
fn dispatched(event_loop: &mut EventLoop<Log>) -> Log {
    let mut told = Vec::new();
    event_loop
        .dispatch(Some(Duration::ZERO), &mut told)
        .expect("dispatched");
    told
}

/// Each of `names`, as the log holds them.
fn log(names: &[&str]) -> Log {
    names.iter().map(|&name| name.to_owned()).collect()
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn descriptors_are_told_in_the_order_they_became_ready() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let mut writers = Vec::new();
    for number in 0..8 {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let read = reader.try_clone().expect("a second descriptor");
        event_loop
            .handle()
            .insert_source(Generic::new(reader), move |_, told: &mut Log| {
                (&read).read_exact(&mut [0; 1])?;
                told.push(format!("pipe {number}"));
                Ok::<_, std::io::Error>(PostAction::Continue)
            })
            .expect("inserted");
        writers.push(writer);
    }
    for &number in &ORDER {
        writers[number].write_all(&[1]).expect("written");
    }
    let expected: Log = ORDER
        .iter()
        .map(|number| format!("pipe {number}"))
        .collect();
    assert_eq!(dispatched(&mut event_loop), expected);
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn pings_are_told_in_the_order_they_were_pinged() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let mut pings = Vec::new();
    for number in 0..8 {
        let (ping, source) = make_ping().expect("a ping");
        event_loop
            .handle()
            .insert_source(source, move |(), told: &mut Log| {
                told.push(format!("ping {number}"));
            })
            .expect("inserted");
        pings.push(ping);
    }
    for &number in &ORDER {
        pings[number].ping();
    }
    let expected: Log = ORDER
        .iter()
        .map(|number| format!("ping {number}"))
        .collect();
    assert_eq!(dispatched(&mut event_loop), expected);
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn timers_due_fire_by_their_deadlines_and_equal_ones_by_their_insertion() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    for &number in &ORDER {
        let after = u64::try_from(1 + number).expect("a number of milliseconds");
        event_loop
            .handle()
            .insert_source(
                Timer::from_duration(Duration::from_millis(after)),
                move |_, told: &mut Log| {
                    told.push(format!("timer {after}"));
                    TimeoutAction::Drop
                },
            )
            .expect("inserted");
    }
    // Every deadline passed, waited for by a timer of another loop.
    let mut waited = EventLoop::<bool>::new().expect("a loop");
    waited
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_millis(9)),
            |_, fired| {
                *fired = true;
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let mut fired = false;
    while !fired {
        waited
            .dispatch(Some(Timeout::Answer.duration()), &mut fired)
            .expect("waited");
    }
    let expected: Log = (1..=8).map(|after| format!("timer {after}")).collect();
    assert_eq!(dispatched(&mut event_loop), expected);
    for number in 0..8 {
        event_loop
            .handle()
            .insert_source(
                Timer::from_duration(Duration::ZERO),
                move |_, told: &mut Log| {
                    told.push(format!("now {number}"));
                    TimeoutAction::Drop
                },
            )
            .expect("inserted");
    }
    let expected: Log = (0..8).map(|number| format!("now {number}")).collect();
    assert_eq!(dispatched(&mut event_loop), expected);
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_channel_hands_each_value_once_in_the_order_sent_and_then_its_end() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let (sender, source) =
        channel::<u32>(NonZeroUsize::new(64).expect("a bound")).expect("a channel");
    event_loop
        .handle()
        .insert_source(source, |received, told: &mut Log| match received {
            Received::Value(value) => told.push(format!("value {value}")),
            Received::Closed => told.push("closed".to_owned()),
        })
        .expect("inserted");
    for value in 0..32 {
        assert!(sender.send(value).is_ok());
    }
    drop(sender);
    let mut expected: Log = (0..32).map(|value| format!("value {value}")).collect();
    expected.push("closed".to_owned());
    assert_eq!(dispatched(&mut event_loop), expected);
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn ready_descriptors_are_told_before_the_timers_due() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(Timer::from_duration(Duration::ZERO), |_, told: &mut Log| {
            told.push("timer".to_owned());
            TimeoutAction::Drop
        })
        .expect("inserted");
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    let read = reader.try_clone().expect("a second descriptor");
    event_loop
        .handle()
        .insert_source(Generic::new(reader), move |_, told: &mut Log| {
            (&read).read_exact(&mut [0; 1])?;
            told.push("pipe".to_owned());
            Ok::<_, std::io::Error>(PostAction::Continue)
        })
        .expect("inserted");
    let (ping, source) = make_ping().expect("a ping");
    event_loop
        .handle()
        .insert_source(source, |(), told: &mut Log| told.push("ping".to_owned()))
        .expect("inserted");
    writer.write_all(&[1]).expect("written");
    ping.ping();
    assert_eq!(dispatched(&mut event_loop), log(&["pipe", "ping", "timer"]));
}

/// The token a callback is to remove, once it is known.
type Victim = Rc<RefCell<Option<RegistrationToken>>>;

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_source_removed_by_an_earlier_callback_is_not_told_then_or_after() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let victim = Victim::default();
    let (first, first_source) = make_ping().expect("a ping");
    let (second, second_source) = make_ping().expect("a ping");
    let (third, third_source) = make_ping().expect("a ping");
    let handle = event_loop.handle();
    let removing = Rc::clone(&victim);
    event_loop
        .handle()
        .insert_source(first_source, move |(), told: &mut Log| {
            told.push("first".to_owned());
            if let Some(token) = removing.borrow_mut().take() {
                told.push(format!("removed: {}", handle.remove(token).is_ok()));
            }
        })
        .expect("inserted");
    event_loop
        .handle()
        .insert_source(second_source, |(), told: &mut Log| {
            told.push("second".to_owned());
        })
        .expect("inserted");
    let token = event_loop
        .handle()
        .insert_source(third_source, |(), told: &mut Log| {
            told.push("third".to_owned());
        })
        .expect("inserted");
    *victim.borrow_mut() = Some(token);
    first.ping();
    second.ping();
    third.ping();
    assert_eq!(
        dispatched(&mut event_loop),
        log(&["first", "removed: true", "second"])
    );
    // Gone with its source, its ping wakes nothing.
    third.ping();
    assert_eq!(dispatched(&mut event_loop), log(&[]));
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_source_told_before_its_removal_in_the_same_dispatch_is_told_once() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let (first, first_source) = make_ping().expect("a ping");
    let (last, last_source) = make_ping().expect("a ping");
    let token = event_loop
        .handle()
        .insert_source(first_source, |(), told: &mut Log| {
            told.push("first".to_owned());
        })
        .expect("inserted");
    let handle = event_loop.handle();
    let mut once = Some(token);
    event_loop
        .handle()
        .insert_source(last_source, move |(), told: &mut Log| {
            told.push("last".to_owned());
            if let Some(token) = once.take() {
                told.push(format!("removed: {}", handle.remove(token).is_ok()));
            }
        })
        .expect("inserted");
    first.ping();
    last.ping();
    assert_eq!(
        dispatched(&mut event_loop),
        log(&["first", "last", "removed: true"])
    );
    first.ping();
    assert_eq!(dispatched(&mut event_loop), log(&[]));
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_timer_due_and_removed_by_an_earlier_timer_never_fires() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let victim = Victim::default();
    let removing = Rc::clone(&victim);
    let handle = event_loop.handle();
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(Duration::ZERO),
            move |_, told: &mut Log| {
                told.push("first".to_owned());
                if let Some(token) = removing.borrow_mut().take() {
                    told.push(format!("removed: {}", handle.remove(token).is_ok()));
                }
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let token = event_loop
        .handle()
        .insert_source(Timer::from_duration(Duration::ZERO), |_, told: &mut Log| {
            told.push("second".to_owned());
            TimeoutAction::Drop
        })
        .expect("inserted");
    *victim.borrow_mut() = Some(token);
    assert_eq!(
        dispatched(&mut event_loop),
        log(&["first", "removed: true"])
    );
    assert_eq!(dispatched(&mut event_loop), log(&[]));
}

/// Verifies: REQ-SERVING-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_callback_that_removes_its_own_source_is_refused_and_told_again() {
    let mut event_loop = EventLoop::<Log>::new().expect("a loop");
    let own = Victim::default();
    let asking = Rc::clone(&own);
    let handle = event_loop.handle();
    let (ping, source) = make_ping().expect("a ping");
    let token = event_loop
        .handle()
        .insert_source(source, move |(), told: &mut Log| {
            let token = asking.borrow().expect("its token");
            told.push(match handle.remove(token) {
                Ok(()) => "removed".to_owned(),
                Err(Error::Busy) => "busy".to_owned(),
                Err(_) => "refused otherwise".to_owned(),
            });
        })
        .expect("inserted");
    *own.borrow_mut() = Some(token);
    ping.ping();
    assert_eq!(dispatched(&mut event_loop), log(&["busy"]));
    ping.ping();
    assert_eq!(dispatched(&mut event_loop), log(&["busy"]));
}
