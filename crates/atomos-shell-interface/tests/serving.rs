// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's list served on a bus of the test's own, on atomos's event
//! loop, as the shell asks it (decision 0262): `GetItems` answers what is
//! held, every change is said once and whole by `ItemsChanged`, the
//! introspection is the one description's, a call of another shape is
//! refused before it reaches the list, and a list dropped is served no
//! more.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::dispatch::{Dispatcher, Signalled};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{INTROSPECTABLE, INVALID_ARGS};
use atomos_dbus::value::Value;
use atomos_event_loop::{EventLoop, LoopHandle};
use atomos_palette::Accent;
use atomos_shell_interface::interface::{GET_ITEMS, ITEMS_CHANGED, Interface};
use atomos_shell_interface::items;
use atomos_shell_interface::serving::List;
use atomos_shell_model::provided::{Action, Button, Item, Time};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

/// Where the tests serve.
const PATH: &str = "/test/atomos/Provider";

/// How long an answer is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// A timer and a clock, as a provider gives them.
fn items() -> Vec<Item> {
    vec![
        Item {
            id: "t1".to_owned(),
            title: "Eggs".to_owned(),
            icon: Some("timer-symbolic".to_owned()),
            time: Some(Time::CountsDownTo(90_000_000_000)),
            colour: Some(Accent::Teal),
            urgent: true,
            buttons: vec![Button {
                label: "Pause".to_owned(),
                action: Action {
                    name: "pause-timer".to_owned(),
                    target: Some("t1".to_owned()),
                },
            }],
            ..Item::default()
        },
        Item {
            id: "berlin".to_owned(),
            title: "Berlin".to_owned(),
            subtitle: Some("Germany".to_owned()),
            time: Some(Time::Zone("Europe/Berlin".to_owned())),
            action: Some(Action {
                name: "show-world".to_owned(),
                target: None,
            }),
            ..Item::default()
        },
    ]
}

/// A connection to `bus`, driven by `handle`'s loop, and its unique name.
fn connected_on(bus: &Bus, handle: &LoopHandle<()>) -> (Dispatcher, String) {
    let connection = Connection::open(bus.address(), PATIENCE)
        .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)));
    let name = connection.unique_name().to_string();
    let dispatcher = Dispatcher::on_bus(connection, handle, |why| {
        panic!("the connection ended: {why}")
    })
    .unwrap_or_else(|error| panic!("dispatched: {}", atomos_error::said(&error)));
    (dispatcher, name)
}

/// What a client was answered, kept.
type Answers = Rc<RefCell<Vec<Result<Message, Error>>>>;

/// The loop turned until `answers` holds `count`, within an answer's
/// time.
fn until(event_loop: &mut EventLoop<()>, holds: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !holds() {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "nothing came within {PATIENCE:?}");
        event_loop
            .dispatch(Some(left), &mut ())
            .unwrap_or_else(|error| panic!("a turn: {}", atomos_error::said(&error)));
    }
}

/// `call` asked of `client`, answered within the loop's turns: its answer.
fn asked(
    event_loop: &mut EventLoop<()>,
    client: &Dispatcher,
    call: Message,
) -> Result<Message, Error> {
    let answers: Answers = Rc::default();
    let kept = Rc::clone(&answers);
    client
        .call(call, PATIENCE, move |answer| kept.borrow_mut().push(answer))
        .unwrap_or_else(|error| panic!("sent: {}", atomos_error::said(&error)))
        .detach();
    until(event_loop, || !answers.borrow().is_empty());
    answers.borrow_mut().remove(0)
}

/// The items `answer` carries.
fn read(answer: &Result<Message, Error>) -> Vec<Item> {
    let answer = answer
        .as_ref()
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
    let body = answer.body().unwrap_or_default();
    items::read(&body[0]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R14.1, REQ-BUS-165. Technique: scenario (each interface
/// asked empty, filled, a change said once, a change that is none, a call
/// of another shape, Introspect, the list dropped). Oracle: specification
/// (decision 0262: `GetItems` and `ItemsChanged`; the D-Bus
/// Specification: `InvalidArgs` before the call is served).
#[test]
fn a_list_served_answers_what_it_holds_and_says_each_change_once() {
    let bus = Bus::start("shell-interface-serving");
    let mut event_loop = EventLoop::<()>::new()
        .unwrap_or_else(|error| panic!("a loop: {}", atomos_error::said(&error)));
    let handle = event_loop.handle();
    let (provider, unique) = connected_on(&bus, &handle);
    let (client, _) = connected_on(&bus, &handle);
    for interface in [Interface::LiveItems, Interface::DateMenu] {
        let list = Rc::new(RefCell::new(List::new(interface, PATH)));
        let object = Rc::new(
            interface
                .object()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        );
        let served = provider
            .serve(PATH, object, list.clone())
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        let get = || {
            interface
                .get_items(&unique, PATH)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(read(&asked(&mut event_loop, &client, get())), []);
        let heard: Rc<RefCell<Vec<Vec<Item>>>> = Rc::default();
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .interface(interface.word())
            .and_then(|rule| rule.member(ITEMS_CHANGED))
            .unwrap_or_else(|error| panic!("a rule: {}", atomos_error::said(&error)));
        let kept = Rc::clone(&heard);
        let _subscription = client
            .subscribe(rule, move |signalled| {
                if let Signalled::Signal(signal) = signalled {
                    let body = signal.body().unwrap_or_default();
                    kept.borrow_mut().push(
                        items::read(&body[0])
                            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    );
                }
            })
            .unwrap_or_else(|error| panic!("subscribed: {}", atomos_error::said(&error)));
        // The subscription reaches the bus before the change is sent.
        let _ = asked(&mut event_loop, &client, get());
        let change = list
            .borrow_mut()
            .set(items())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(list.borrow().items(), items());
        assert!(
            list.borrow_mut()
                .set(items())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .is_none(),
            "the same items are no change"
        );
        provider
            .send(change.unwrap_or_else(|| panic!("the change said")))
            .unwrap_or_else(|error| panic!("sent: {}", atomos_error::said(&error)));
        until(&mut event_loop, || heard.borrow().len() == 1);
        assert_eq!(read(&asked(&mut event_loop, &client, get())), items());
        assert_eq!(*heard.borrow(), [items()]);
        let other = get()
            .with_body(vec![Value::from("more")])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        match asked(&mut event_loop, &client, other) {
            Err(Error::Refused { name, .. }) => assert_eq!(name, INVALID_ARGS.word()),
            other => panic!("a call of another shape answered: {other:?}"),
        }
        let introspect = Message::method_call(PATH, "Introspect")
            .and_then(|call| call.with_interface(INTROSPECTABLE))
            .and_then(|call| call.with_destination(&unique))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = asked(&mut event_loop, &client, introspect)
            .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
        let document = document.body().unwrap_or_default()[0]
            .string()
            .unwrap_or_default()
            .to_owned();
        assert!(document.contains(&format!("<interface name=\"{}\">", interface.word())));
        assert!(document.contains(&format!("<method name=\"{GET_ITEMS}\">")));
        assert!(document.contains(&format!("<signal name=\"{ITEMS_CHANGED}\">")));
        drop(served);
        assert!(
            asked(&mut event_loop, &client, get()).is_err(),
            "a list dropped is served no more"
        );
    }
}
