// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's list served on the harness's private bus, as the shell asks
//! it (decision 0262): `GetItems` answers what is held, every change is
//! said once and whole by `ItemsChanged`, the introspection is the calls'
//! and a list dropped is served no more.

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_label_colour::Colour;
use atomos_shell_interface::interface::{
    Call, DATE_MENU_XML, GET_ITEMS, ITEMS_CHANGED, Interface, LIVE_ITEMS_XML,
};
use atomos_shell_interface::items;
use atomos_shell_interface::serving::Served;
use atomos_shell_model::provided::{Action, Button, DATE_MENU, Item, LIVE_ITEMS, Time};
use atomos_testkit::timeout::Timeout;
use gio::prelude::*;

/// Where the tests serve.
const PATH: &str = "/test/atomos/Provider";

fn main() -> ExitCode {
    Harness::new(vec![
        Test::new("a_list_served_answers_what_it_holds", answers_what_it_holds),
        Test::new("a_change_is_said_once_and_whole", said_once_and_whole),
        Test::new(
            "each_introspection_is_its_calls",
            introspection_is_its_calls,
        ),
        Test::new("a_call_of_another_shape_is_refused", other_calls_refused),
        Test::new("a_list_dropped_is_served_no_more", dropped_no_more),
        Test::new("a_list_served_twice_at_one_path_is_refused", served_twice),
    ])
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A connection of the test's own to the private bus.
fn connection() -> gio::DBusConnection {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Runs the main context until `done`, or fails the test past the
/// answer's bound.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} did not happen in time"
        );
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `GetItems` of `interface` asked of `provider` from `client`.
fn asked(
    client: &gio::DBusConnection,
    provider: &gio::DBusConnection,
    interface: Interface,
) -> Result<glib::Variant, glib::Error> {
    let name = provider.unique_name().map(|name| name.to_string());
    glib::MainContext::default().block_on(client.call_future(
        name.as_deref(),
        PATH,
        interface.word(),
        GET_ITEMS,
        None,
        None,
        gio::DBusCallFlags::NONE,
        2000,
    ))
}

/// A timer and a clock, as a provider gives them.
fn items() -> Vec<Item> {
    vec![
        Item {
            id: "t1".to_owned(),
            title: "Eggs".to_owned(),
            icon: Some("timer-symbolic".to_owned()),
            time: Some(Time::CountsDownTo(90_000_000_000)),
            colour: Some(Colour::Teal),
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

fn answers_what_it_holds() {
    let (provider, client) = (connection(), connection());
    for interface in [Interface::LiveItems, Interface::DateMenu] {
        let served = Served::on(&provider, PATH, interface)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let empty = asked(&client, &provider, interface)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(items::read(&empty.child_value(0)), Ok(Vec::new()));
        assert_eq!(served.set(items()), Ok(true));
        assert_eq!(served.items(), items());
        let answer = asked(&client, &provider, interface)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(items::read(&answer.child_value(0)), Ok(items()));
    }
}

fn said_once_and_whole() {
    let (provider, client) = (connection(), connection());
    let served = Served::on(&provider, PATH, Interface::LiveItems)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let heard: Rc<RefCell<Vec<Vec<Item>>>> = Rc::default();
    let _subscription = client.subscribe_to_signal(
        provider.unique_name().as_deref(),
        Some(LIVE_ITEMS),
        Some(ITEMS_CHANGED),
        Some(PATH),
        None,
        gio::DBusSignalFlags::NONE,
        {
            let heard = Rc::clone(&heard);
            move |signal| {
                let list = items::read(&signal.parameters.child_value(0))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                heard.borrow_mut().push(list);
            }
        },
    );
    // The subscription reaches the bus before the change is sent.
    let _ = asked(&client, &provider, Interface::LiveItems);
    assert_eq!(served.set(items()), Ok(true));
    assert_eq!(
        served.set(items()),
        Ok(false),
        "the same items are no change"
    );
    assert_eq!(served.set(Vec::new()), Ok(true));
    until("both changes heard", || heard.borrow().len() == 2);
    // Nothing more comes: the change that was none was not said.
    let _ = asked(&client, &provider, Interface::LiveItems);
    let context = glib::MainContext::default();
    while context.iteration(false) {}
    assert_eq!(*heard.borrow(), [items(), Vec::new()]);
}

fn introspection_is_its_calls() {
    for (interface, xml, name) in [
        (Interface::LiveItems, LIVE_ITEMS_XML, LIVE_ITEMS),
        (Interface::DateMenu, DATE_MENU_XML, DATE_MENU),
    ] {
        assert_eq!(interface.word(), name);
        assert_eq!(interface.xml(), xml);
        let info = interface
            .info()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(info.lookup_method(GET_ITEMS).is_some());
        assert!(info.lookup_signal(ITEMS_CHANGED).is_some());
        assert!(info.lookup_method("SetItems").is_none());
        assert_eq!(
            <Call as gio::prelude::DBusMethodCall>::parse_call(
                PATH,
                Some(name),
                GET_ITEMS,
                ().to_variant()
            ),
            Ok(Call::GetItems)
        );
    }
}

fn other_calls_refused() {
    let unknown = <Call as gio::prelude::DBusMethodCall>::parse_call(
        PATH,
        Some(LIVE_ITEMS),
        "SetItems",
        ().to_variant(),
    );
    assert!(
        unknown.is_err_and(|error| error.matches(gio::DBusError::UnknownMethod)
            && error.message().contains(LIVE_ITEMS))
    );
    let nameless =
        <Call as gio::prelude::DBusMethodCall>::parse_call(PATH, None, "SetItems", ().to_variant());
    assert!(nameless.is_err_and(|error| error.message().contains("the interface")));
    let shaped = <Call as gio::prelude::DBusMethodCall>::parse_call(
        PATH,
        Some(LIVE_ITEMS),
        GET_ITEMS,
        (1_u32,).to_variant(),
    );
    assert!(shaped.is_err_and(|error| error.matches(gio::DBusError::InvalidArgs)));
}

fn dropped_no_more() {
    let (provider, client) = (connection(), connection());
    let served = Served::on(&provider, PATH, Interface::DateMenu)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(asked(&client, &provider, Interface::DateMenu).is_ok());
    drop(served);
    assert!(asked(&client, &provider, Interface::DateMenu).is_err());
    // A list served on a connection that closed takes nothing back.
    let closing = connection();
    let served = Served::on(&closing, PATH, Interface::DateMenu)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The close's end is not the moment the connection refuses to send:
    // GIO returns the close when its worker has shut the stream, and marks
    // the connection closed when the worker's read then fails, two events
    // of its thread in no fixed order. `closed` is said after the mark, so
    // waiting for it settles the order (measurement 0214).
    let vanished = Arc::new(OnceLock::new());
    closing.connect_closed({
        let vanished = Arc::clone(&vanished);
        move |_, remote_peer_vanished, _| {
            let _ = vanished.set(remote_peer_vanished);
        }
    });
    glib::MainContext::default()
        .block_on(closing.close_future())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until("the connection's closed", || vanished.get().is_some());
    assert_eq!(vanished.get(), Some(&false), "closed here, not by the bus");
    assert!(
        served
            .set(items())
            .is_err_and(|error| error.matches(gio::IOErrorEnum::Closed)),
        "a closed connection sends nothing"
    );
    assert_eq!(served.items(), items(), "the items are held all the same");
    drop(served);
}

fn served_twice() {
    let provider = connection();
    let _served = Served::on(&provider, PATH, Interface::LiveItems)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(Served::on(&provider, PATH, Interface::LiveItems).is_err());
}
