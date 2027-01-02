// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarms' interface served and asked on atomos's event loop, over a
//! bus of the test's own (decision 0393): a call answered from its one
//! description, a command carried out and said again by `Changed`, a
//! refusal of the interface's own names, and a call of other arguments
//! refused by `atomos-dbus` before it reaches what serves it.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_clocks_interface::interface::{self, Call, Refusal};
use atomos_clocks_model::record::{Record, Value as Kept};
use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::description::{Interface, Method, Property};
use atomos_dbus::dispatch::{Dispatcher, Signalled};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::served::{Implementation, Outcome};
use atomos_dbus::value::Value;
use atomos_event_loop::{EventLoop, LoopHandle};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

/// How long an answer is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// What the test serves: the alarms and timers it holds, and the
/// `Changed` each command makes, for the test to send.
#[derive(Default)]
struct Held {
    alarms: Vec<Record>,
    timers: Vec<Record>,
    said: Vec<Message>,
}

impl Implementation for Held {
    fn call(&mut self, _: &'static Interface, method: &'static Method, call: &Message) -> Outcome {
        let read = Call::read(method, call.body().unwrap_or_default());
        match read {
            Ok(Call::Get) => Outcome::Returned(interface::lists(&self.alarms, &self.timers)),
            Ok(Call::SetAlarm(record)) => {
                self.alarms.push(record);
                self.said
                    .extend(interface::changed(&self.alarms, &self.timers).ok());
                Outcome::Returned(Vec::new())
            }
            Ok(Call::StopAlarm(id)) => {
                Outcome::Failed(Refusal::NotRinging.failure(format!("{id} is not ringing")))
            }
            Ok(_) | Err(_) => Outcome::Failed(Refusal::Failed.failure("not served here")),
        }
    }

    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        Value::from(false)
    }
}

/// A connection to `bus`.
fn connected(bus: &Bus) -> Connection {
    Connection::open(bus.address(), PATIENCE)
        .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
}

/// `connection` driven by `handle`'s loop.
fn dispatched(connection: Connection, handle: &LoopHandle<()>) -> Dispatcher {
    Dispatcher::on_bus(connection, handle, |why| {
        panic!("the connection ended: {why}")
    })
    .unwrap_or_else(|error| panic!("dispatched: {}", atomos_error::said(&error)))
}

/// The loop turned until `holds`, within an answer's time: whether it
/// came.
fn until(event_loop: &mut EventLoop<()>, holds: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    while !holds() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        event_loop
            .dispatch(Some(left), &mut ())
            .unwrap_or_else(|error| panic!("a turn: {}", atomos_error::said(&error)));
    }
    true
}

/// What a `Changed` heard said.
type Said = Option<(Vec<Record>, Vec<Record>)>;

/// What the client was answered, kept.
type Answers = Rc<RefCell<Vec<Result<Message, Error>>>>;

/// `call` asked of `client`, its answer kept in `answers`.
fn ask(client: &Dispatcher, call: Message, answers: &Answers) {
    let answers = Rc::clone(answers);
    client
        .call(call, PATIENCE, move |answer| {
            answers.borrow_mut().push(answer);
        })
        .unwrap_or_else(|error| panic!("sent: {}", atomos_error::said(&error)))
        .detach();
}

/// Verifies: R14.1, REQ-BUS-165. Technique: scenario (`Get`, a command and
/// its `Changed`, a refusal, a call of other arguments, `Introspect`). Oracle:
/// specification (decision 0138: the interface's answers and refusals;
/// the D-Bus Specification: `InvalidArgs` before the call is served).
#[test]
fn the_alarms_are_served_and_asked_on_the_event_loop() {
    let bus = Bus::start("clocks-interface-served");
    let mut event_loop = EventLoop::<()>::new()
        .unwrap_or_else(|error| panic!("a loop: {}", atomos_error::said(&error)));
    let handle = event_loop.handle();
    let mut owner = connected(&bus);
    assert_eq!(
        owner
            .request_name(interface::NAME, 4, PATIENCE)
            .unwrap_or_else(|error| panic!("the name: {}", atomos_error::said(&error))),
        1
    );
    let service = dispatched(owner, &handle);
    let alarms = Rc::new(RefCell::new(Held::default()));
    let object = Rc::new(
        interface::object().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    let _served = service
        .serve(interface::PATH, object, alarms.clone())
        .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
    let client = dispatched(connected(&bus), &handle);
    let heard: Rc<RefCell<Vec<Said>>> = Rc::default();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(interface::INTERFACE.word())
        .and_then(|rule| rule.member(interface::CHANGED))
        .unwrap_or_else(|error| panic!("a rule: {}", atomos_error::said(&error)));
    let kept = Rc::clone(&heard);
    let _subscription = client
        .subscribe(rule, move |signalled| {
            if let Signalled::Signal(signal) = signalled {
                kept.borrow_mut()
                    .push(interface::said(signal.body().unwrap_or_default()));
            }
        })
        .unwrap_or_else(|error| panic!("subscribed: {}", atomos_error::said(&error)));
    let answers: Answers = Rc::default();
    let name = interface::NAME.word();
    let alarm = vec![("name".to_owned(), Kept::Text("Wake".to_owned()))];
    for call in [
        Call::Get,
        Call::SetAlarm(alarm.clone()),
        Call::StopAlarm("a".to_owned()),
    ] {
        let asked = call
            .message(name)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        ask(&client, asked, &answers);
    }
    let mistyped = Message::method_call(interface::PATH, "StopAlarm")
        .and_then(|call| call.with_interface(interface::INTERFACE))
        .and_then(|call| call.with_destination(name))
        .and_then(|call| call.with_body(vec![Value::Int32(7)]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    ask(&client, mistyped, &answers);
    let introspect = Message::method_call(interface::PATH, "Introspect")
        .and_then(|call| call.with_interface(atomos_dbus::specified::INTROSPECTABLE))
        .and_then(|call| call.with_destination(name))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    ask(&client, introspect, &answers);
    assert!(until(&mut event_loop, || answers.borrow().len() == 5));
    // The command's Changed, sent by the service as it would.
    for signal in alarms.borrow_mut().said.drain(..) {
        service
            .send(signal)
            .unwrap_or_else(|error| panic!("sent: {}", atomos_error::said(&error)));
    }
    assert!(until(&mut event_loop, || !heard.borrow().is_empty()));
    let answers = answers.borrow();
    let answer = |index: usize| -> &Message {
        answers[index]
            .as_ref()
            .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)))
    };
    assert_eq!(
        interface::said(answer(0).body().unwrap_or_default()),
        Some((Vec::new(), Vec::new())),
        "Get, before any alarm"
    );
    assert_eq!(answer(1).kind(), Kind::MethodReturn);
    let refused = |index: usize| match &answers[index] {
        Err(Error::Refused { name, .. }) => name.clone(),
        other => panic!("refused: {other:?}"),
    };
    assert_eq!(refused(2), Refusal::NotRinging.name().word());
    assert_eq!(refused(3), "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(
        alarms.borrow().alarms,
        std::slice::from_ref(&alarm),
        "StopAlarm(i) never served"
    );
    let document = answer(4).body().unwrap_or_default()[0]
        .string()
        .unwrap_or_default()
        .to_owned();
    assert!(document.contains("<method name=\"SnoozeAlarm\">"));
    assert_eq!(*heard.borrow(), [Some((vec![alarm], Vec::new()))]);
}
