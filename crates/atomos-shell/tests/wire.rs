// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's interfaces on the wire as GDBus wrote them before their move
//! onto atomos-dbus (decisions 0262 and 0393): the live items' and the date
//! menu's `GetItems` answer and `ItemsChanged`, every call and answer of
//! `org.gnome.Shell.SearchProvider2`, and the `ActivateAction` an item's
//! action is run by. Each message as atomos-shell-interface makes it is
//! held to GDBus's of the same header's fields and of a body GLib wrote by
//! hand: the bodies one run of bytes, the same signature, and each side's
//! bytes read by the other -- GDBus's by atomos-dbus and the interface's
//! own readers, atomos-dbus's by GDBus -- to the same values. The clients
//! and providers of before and after read one another.
//!
//! No bus and no loop: GDBus writes and reads a message's bytes alone.

use std::num::NonZeroU32;

use atomos_dbus::message::Message;
use atomos_dbus::served;
use atomos_dbus::value::{Array, Value};
use atomos_palette::Accent;
use atomos_shell_interface::application::{
    self, ACTIVATE_ACTION, ACTIVATION_TOKEN, APPLICATION, STARTUP_ID,
};
use atomos_shell_interface::interface::{GET_ITEMS, ITEMS_CHANGED, Interface};
use atomos_shell_interface::items;
use atomos_shell_interface::search::{
    self, Activate, Answer, Call, Initial, Launch, Metas, Owed, Subsearch,
};
use atomos_shell_interface::serving::List;
use atomos_shell_model::provided::{Action, Button, Item, Malformed, Meta, Time};
use gio::prelude::*;

/// The provider's name on the bus, which the calls are addressed to.
const PROVIDER: &str = "org.example.Clocks";

/// The object the provider serves its interfaces at.
const PATH: &str = "/org/example/Clocks";

/// The body of the message `bytes`: its last bytes, as many as its
/// header's length of the body (the D-Bus specification's header, the
/// length at its fifth to eighth byte, little-endian as both write it).
fn wire_body(bytes: &[u8]) -> &[u8] {
    let length = bytes
        .get(4..8)
        .and_then(|length| <[u8; 4]>::try_from(length).ok())
        .map_or(0, u32::from_le_bytes);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    bytes
        .get(bytes.len().saturating_sub(length)..)
        .unwrap_or_default()
}

/// Holds `ours`, the message atomos-dbus writes, to `theirs`, GDBus's of
/// the same header's fields and the same values, `what` naming the pair:
/// the two bodies one run of bytes, GDBus's read by atomos-dbus to the
/// signature and the values of `ours`, and the bytes of `ours` read by
/// GDBus to the signature and the body of `theirs`. Hands back GDBus's
/// message as atomos-dbus read it, for the interface's own reader.
fn held_to_gdbus(ours: &Message, theirs: &gio::DBusMessage, what: &str) -> Message {
    let our_bytes = ours
        .encode(NonZeroU32::MIN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    theirs.set_serial(1);
    let their_bytes = theirs
        .to_blob(gio::DBusCapabilityFlags::empty())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(wire_body(&our_bytes), wire_body(&their_bytes), "{what}");
    let read = Message::read(&their_bytes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        read.signature().to_string(),
        ours.signature().to_string(),
        "{what}"
    );
    assert_eq!(read.body().ok(), ours.body().ok(), "{what}");
    let gdbus_read = gio::DBusMessage::from_blob(&our_bytes, gio::DBusCapabilityFlags::empty())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(gdbus_read.signature(), theirs.signature(), "{what}");
    assert_eq!(gdbus_read.body(), theirs.body(), "{what}");
    read
}

/// An `a{sv}` as GLib writes one: each of `entries` a dictionary entry,
/// its value boxed in a variant of its own type, in their order.
fn gdbus_dictionary(entries: Vec<(&str, glib::Variant)>) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(
        glib::VariantTy::VARDICT.element(),
        entries.into_iter().map(|(key, value)| {
            glib::Variant::from_dict_entry(&key.to_variant(), &glib::Variant::from_variant(&value))
        }),
    )
}

/// An item as a provider of GDBus wrote it: its `a{sv}`, every key it has,
/// in the order the interface's writer has them (`items::written`).
fn gdbus_item(item: &Item) -> glib::Variant {
    let mut entries = vec![
        ("id", item.id.to_variant()),
        ("title", item.title.to_variant()),
    ];
    entries.extend(
        item.subtitle
            .as_ref()
            .map(|subtitle| ("subtitle", subtitle.to_variant())),
    );
    entries.extend(item.icon.as_ref().map(|icon| ("icon", icon.to_variant())));
    entries.extend(item.time.as_ref().map(|time| match time {
        Time::CountsDownTo(at) => ("counts-down-to", at.to_variant()),
        Time::CountsUpFrom(at) => ("counts-up-from", at.to_variant()),
        Time::StandsAt(at) => ("stands-at", at.to_variant()),
        Time::Zone(zone) => ("zone", zone.to_variant()),
        Time::At(at) => ("at", at.to_variant()),
    }));
    entries.extend(
        item.colour
            .map(|colour| ("colour", colour.word().to_variant())),
    );
    if item.urgent {
        entries.push(("urgent", true.to_variant()));
    }
    entries.extend(
        item.action
            .as_ref()
            .map(|action| ("action", action.detailed().to_variant())),
    );
    if !item.buttons.is_empty() {
        let pairs: Vec<(String, String)> = item
            .buttons
            .iter()
            .map(|button| (button.label.clone(), button.action.detailed()))
            .collect();
        entries.push(("buttons", pairs.to_variant()));
    }
    gdbus_dictionary(entries)
}

/// The list of items as GDBus wrote it: an `aa{sv}`.
fn gdbus_items(items: &[Item]) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, items.iter().map(gdbus_item))
}

/// The application's action `name`, with the string `target` where it has
/// one.
fn app_action(name: &str, target: Option<&str>) -> Action {
    Action {
        name: name.to_owned(),
        target: target.map(str::to_owned),
    }
}

/// Items that have, between them, every key an item is written with --
/// each kind of time, a colour, the urgency, an action with a target and
/// one without, three buttons and one -- and texts of one, three, four and
/// seven bytes and none, so that each entry is padded otherwise.
fn items_of_every_key() -> Vec<Item> {
    vec![
        Item {
            id: "timer-1".to_owned(),
            title: "Tea".to_owned(),
            subtitle: Some("Steeping".to_owned()),
            icon: Some("alarm-symbolic".to_owned()),
            time: Some(Time::CountsDownTo(93_000_000_000)),
            colour: Some(Accent::Teal),
            urgent: true,
            action: Some(app_action("show-timer", Some("timer-1"))),
            buttons: vec![
                Button {
                    label: "Pause".to_owned(),
                    action: app_action("pause-timer", Some("timer-1")),
                },
                Button {
                    label: "Add a minute".to_owned(),
                    action: app_action("add-minute", None),
                },
                Button {
                    label: "Off".to_owned(),
                    action: app_action("stop.all", None),
                },
            ],
        },
        Item {
            id: "s".to_owned(),
            title: String::new(),
            time: Some(Time::CountsUpFrom(-5_000_000_000)),
            ..Item::default()
        },
        Item {
            id: "lap".to_owned(),
            title: "Stopwatch".to_owned(),
            icon: Some("stopwatch-symbolic".to_owned()),
            time: Some(Time::StandsAt(61_500_000_000)),
            buttons: vec![Button {
                label: "Lap".to_owned(),
                action: app_action("lap", Some("lap")),
            }],
            ..Item::default()
        },
        Item {
            id: "berlin".to_owned(),
            title: "Berlin".to_owned(),
            subtitle: Some("Tomorrow".to_owned()),
            time: Some(Time::Zone("Europe/Berlin".to_owned())),
            colour: Some(Accent::Purple),
            ..Item::default()
        },
        Item {
            id: "next-alarm".to_owned(),
            title: "Alarm".to_owned(),
            time: Some(Time::At(1_798_761_600)),
            action: Some(app_action("show-alarms", None)),
            ..Item::default()
        },
    ]
}

/// The items of `message`'s one `aa{sv}`, by the interface's reader.
fn items_in(message: &Message) -> Result<Vec<Item>, Malformed> {
    let Ok([list]) = message.body() else {
        return Err(Malformed::Shape);
    };
    items::read(list)
}

/// `GetItems` of `interface` answered with `items` as a provider's served
/// list answers it, and as GDBus answered it.
fn get_items_answered(interface: Interface, items: &[Item]) -> (Message, gio::DBusMessage) {
    let call = interface
        .get_items(PROVIDER, PATH)
        .and_then(|call| call.encode(NonZeroU32::MIN))
        .and_then(|bytes| Message::read(&bytes))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut list = List::new(interface, PATH);
    list.set(items.to_vec())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let object = interface
        .object()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer = served::answer(&object, &[], &call, &mut list)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply
        .unwrap_or_else(|| panic!("GetItems is answered"));
    let gdbus_call =
        gio::DBusMessage::new_method_call(Some(PROVIDER), PATH, Some(interface.word()), GET_ITEMS);
    gdbus_call.set_serial(1);
    let gdbus_answer = gdbus_call.new_method_reply();
    gdbus_answer.set_body(&glib::Variant::tuple_from_iter([gdbus_items(items)]));
    (answer, gdbus_answer)
}

/// `ItemsChanged` and `GetItems`' answer of both interfaces, as
/// atomos-shell-interface writes them, hold the very body GDBus wrote of
/// the same items -- every key an item has, a list of them and an empty
/// list -- and each reads the other's back equal, the interface's reader
/// GDBus's items.
///
/// Verifies: R21.6. Technique: differential (GDBus's writer). Oracle:
/// reference implementation.
#[test]
fn live_items_and_date_menu_entries_are_the_bytes_gdbus_writes() {
    for interface in [Interface::LiveItems, Interface::DateMenu] {
        for items in [items_of_every_key(), Vec::new()] {
            let what = format!("{} with {} items", interface.word(), items.len());
            let signal = interface
                .items_changed(PATH, &items)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let gdbus_signal = gio::DBusMessage::new_signal(PATH, interface.word(), ITEMS_CHANGED);
            gdbus_signal.set_body(&glib::Variant::tuple_from_iter([gdbus_items(&items)]));
            let read = held_to_gdbus(&signal, &gdbus_signal, &what);
            assert_eq!(items_in(&read), Ok(items.clone()), "{what}");
            let (answer, gdbus_answer) = get_items_answered(interface, &items);
            let read = held_to_gdbus(&answer, &gdbus_answer, &what);
            assert_eq!(items_in(&read), Ok(items), "{what}");
        }
    }
}

/// `words`, owned.
fn owned_words(words: &[&str]) -> Vec<String> {
    words.iter().copied().map(str::to_owned).collect()
}

/// Descriptions with every key the interface writes and without the
/// optional ones, an empty name and an empty description among them.
fn metas_of_every_key() -> Vec<Meta> {
    vec![
        Meta {
            id: "timer-1".to_owned(),
            name: "Tea".to_owned(),
            description: Some("3:00 left".to_owned()),
            icon: Some(". GThemedIcon alarm-symbolic".to_owned()),
        },
        Meta {
            id: "s".to_owned(),
            name: "Stopwatch".to_owned(),
            description: None,
            icon: None,
        },
        Meta {
            id: "abcdefg".to_owned(),
            name: String::new(),
            description: Some(String::new()),
            icon: None,
        },
    ]
}

/// Each method's call, with terms and results of one, three, four and
/// seven bytes, and with empty lists, each with an answer of its kind.
fn search_exchanges() -> Vec<(Call, Answer)> {
    vec![
        (
            Call::Initial(Initial {
                terms: owned_words(&["a", "tea", "time", "minutes"]),
            }),
            Answer::Results(owned_words(&["timer-1", "s", "abcdefg"])),
        ),
        (
            Call::Initial(Initial { terms: Vec::new() }),
            Answer::Results(Vec::new()),
        ),
        (
            Call::Subsearch(Subsearch {
                previous: owned_words(&["timer-1", "s"]),
                terms: owned_words(&["tea", "time"]),
            }),
            Answer::Results(owned_words(&["s"])),
        ),
        (
            Call::Subsearch(Subsearch {
                previous: Vec::new(),
                terms: owned_words(&["abcd"]),
            }),
            Answer::Results(Vec::new()),
        ),
        (
            Call::Metas(Metas {
                identifiers: owned_words(&["timer-1", "s", "abcdefg"]),
            }),
            Answer::Metas(metas_of_every_key()),
        ),
        (
            Call::Metas(Metas {
                identifiers: Vec::new(),
            }),
            Answer::Metas(Vec::new()),
        ),
        (
            Call::Activate(Activate {
                identifier: "timer-1".to_owned(),
                terms: owned_words(&["tea"]),
                timestamp: 4_000_000_000,
            }),
            Answer::Done,
        ),
        (
            Call::Activate(Activate {
                identifier: String::new(),
                terms: Vec::new(),
                timestamp: 0,
            }),
            Answer::Done,
        ),
        (
            Call::Launch(Launch {
                terms: owned_words(&["tea", "a"]),
                timestamp: 7,
            }),
            Answer::Done,
        ),
        (
            Call::Launch(Launch {
                terms: Vec::new(),
                timestamp: u32::MAX,
            }),
            Answer::Done,
        ),
    ]
}

/// The arguments of `call` as the shell's GDBus wrote them: a tuple of the
/// method's in arguments.
fn gdbus_search_arguments(call: &Call) -> glib::Variant {
    match call {
        Call::Initial(Initial { terms }) => glib::Variant::tuple_from_iter([terms.to_variant()]),
        Call::Subsearch(Subsearch { previous, terms }) => {
            glib::Variant::tuple_from_iter([previous.to_variant(), terms.to_variant()])
        }
        Call::Metas(Metas { identifiers }) => {
            glib::Variant::tuple_from_iter([identifiers.to_variant()])
        }
        Call::Activate(Activate {
            identifier,
            terms,
            timestamp,
        }) => glib::Variant::tuple_from_iter([
            identifier.to_variant(),
            terms.to_variant(),
            timestamp.to_variant(),
        ]),
        Call::Launch(Launch { terms, timestamp }) => {
            glib::Variant::tuple_from_iter([terms.to_variant(), timestamp.to_variant()])
        }
    }
}

/// The body of `answer` as a provider of GDBus wrote it: the method's out
/// arguments, `as` or `aa{sv}` with the keys the shell reads; none for an
/// answer of nothing.
fn gdbus_search_answer(answer: &Answer) -> Option<glib::Variant> {
    match answer {
        Answer::Results(results) => Some(glib::Variant::tuple_from_iter([results.to_variant()])),
        Answer::Metas(metas) => {
            let metas = metas.iter().map(|meta| {
                let mut entries = vec![
                    ("id", meta.id.to_variant()),
                    ("name", meta.name.to_variant()),
                ];
                entries.extend(
                    meta.description
                        .as_ref()
                        .map(|description| ("description", description.to_variant())),
                );
                entries.extend(meta.icon.as_ref().map(|icon| ("gicon", icon.to_variant())));
                gdbus_dictionary(entries)
            });
            Some(glib::Variant::tuple_from_iter([
                glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, metas),
            ]))
        }
        Answer::Done => None,
    }
}

/// The answer of `asked`'s kind the shell reads in `message`: the results
/// of their one `as`, the descriptions of their one `aa{sv}` by the
/// interface's reader, nothing of an empty body.
fn search_answer_in(asked: &Answer, message: &Message) -> Option<Answer> {
    let body = message.body().unwrap_or_default();
    match (asked, body) {
        (Answer::Results(_), _) => Answer::results(body).map(Answer::Results),
        (Answer::Metas(_), [metas]) => items::metas(metas).ok().map(Answer::Metas),
        (Answer::Done, []) => Some(Answer::Done),
        _ => None,
    }
}

/// The answer to `call`, atomos-dbus's read back from its bytes as a
/// provider reads it off the wire, with `answer`, as the provider's
/// `Owed` makes it.
fn search_answered(call: &Message, answer: &Answer) -> Message {
    call.encode(NonZeroU32::MIN)
        .and_then(|bytes| Message::read(&bytes))
        .and_then(|call| Owed::of(&call))
        .and_then(|owed| owed.answered(Ok(answer.clone())))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("the call is answered"))
}

/// Each call of `org.gnome.Shell.SearchProvider2` the shell makes, and
/// each answer a provider makes to it, as atomos-shell-interface writes
/// them, hold the very body GDBus wrote of the same arguments -- lists of
/// texts of every padding, empty lists, empty texts, the extreme
/// timestamps, descriptions with and without their optional keys -- and
/// each reads the other's back equal, the interface's readers GDBus's
/// calls and answers.
///
/// Verifies: R21.6. Technique: differential (GDBus's writer). Oracle:
/// reference implementation.
#[test]
fn search_calls_and_answers_are_the_bytes_gdbus_writes() {
    for (call, answer) in search_exchanges() {
        let what = format!("{call:?} answered {answer:?}");
        let ours = call
            .message(PROVIDER, PATH)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let theirs = gio::DBusMessage::new_method_call(
            Some(PROVIDER),
            PATH,
            Some(search::NAME.word()),
            call.method(),
        );
        theirs.set_body(&gdbus_search_arguments(&call));
        let read = held_to_gdbus(&ours, &theirs, &what);
        let method = search::DESCRIPTION
            .method(call.method())
            .unwrap_or_else(|| panic!("{} is described", call.method()));
        assert_eq!(
            Call::read(method, read.body().unwrap_or_default()),
            Ok(call.clone()),
            "{what}"
        );
        let our_answer = search_answered(&ours, &answer);
        theirs.set_serial(1);
        let their_answer = theirs.new_method_reply();
        if let Some(body) = gdbus_search_answer(&answer) {
            their_answer.set_body(&body);
        }
        let read = held_to_gdbus(&our_answer, &their_answer, &what);
        assert_eq!(search_answer_in(&answer, &read), Some(answer), "{what}");
    }
}

/// An action's case: its name, its parameter as atomos-dbus and as GLib
/// write it, and the activation token.
type ActionCase<'a> = (
    &'a str,
    Option<Value>,
    Option<glib::Variant>,
    Option<&'a str>,
);

/// `ActivateAction(s, av, a{sv})` as the shell asks it of a provider's
/// app -- with no parameter and no token, a string parameter and a token,
/// a list of files and no token, no parameter and a token -- holds the
/// very body GDBus wrote of the same action, its parameter boxed and the
/// token under both keys, and each reads the other's back equal.
///
/// Verifies: R18.9, R22.88. Technique: differential (GDBus's writer).
/// Oracle: reference implementation.
#[test]
fn an_action_s_call_is_the_bytes_gdbus_writes() {
    let files = owned_words(&["file:///a", "file:///tmp/tea%20time.txt"]);
    let cases: [ActionCase<'_>; 4] = [
        ("show", None, None, None),
        (
            "show-timer",
            Some(Value::from("timer-1")),
            Some("timer-1".to_variant()),
            Some("t-1"),
        ),
        (
            "open",
            Some(Value::Array(Array::of_strings(files.clone()))),
            Some(files.to_variant()),
            None,
        ),
        ("stop", None, None, Some("abcdefg")),
    ];
    for (action, parameter, gdbus_parameter, token) in cases {
        let what = format!("{action} with {parameter:?} and {token:?}");
        let ours = application::activate_action_at(PROVIDER, PATH, action, parameter, token)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let theirs = gio::DBusMessage::new_method_call(
            Some(PROVIDER),
            PATH,
            Some(APPLICATION.word()),
            ACTIVATE_ACTION,
        );
        let platform_data: Vec<(&str, glib::Variant)> = token
            .into_iter()
            .flat_map(|token| {
                [
                    (ACTIVATION_TOKEN, token.to_variant()),
                    (STARTUP_ID, token.to_variant()),
                ]
            })
            .collect();
        theirs.set_body(&glib::Variant::tuple_from_iter([
            action.to_variant(),
            glib::Variant::array_from_iter_with_type(
                glib::VariantTy::VARIANT,
                gdbus_parameter.map(|parameter| glib::Variant::from_variant(&parameter)),
            ),
            gdbus_dictionary(platform_data),
        ]));
        let read = held_to_gdbus(&ours, &theirs, &what);
        assert_eq!(read.signature().to_string(), "sava{sv}", "{what}");
        assert_eq!(
            read.body().ok().and_then(|body| body.get(2)),
            Some(&Value::Array(application::platform_data(token))),
            "{what}"
        );
    }
}
