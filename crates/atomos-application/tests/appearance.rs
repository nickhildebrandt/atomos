// SPDX-License-Identifier: Apache-2.0

//! The desktop's appearance read from the Settings portal: the reading of
//! its two namespaces and of one change, by their keys' types; and a
//! window that follows a stand-in portal on a bus of the test's own --
//! dark at the first answer, light again at a change, each repainting the
//! window without laying it out again; the scroll bars, which take room,
//! laying it out; and a portal that answers nothing the window can use,
//! told, the appearance kept.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use atomos_application::appearance::{changed, follow, read};
use atomos_dbus::dispatch::Dispatcher;
use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_monotonic::{Deadline, Monotonic};
use atomos_portal_interface::client::Portal;
use atomos_portal_interface::desktop::{NAME, PATH};
use atomos_portal_interface::results::Error;
use atomos_portal_interface::settings::{
    APPEARANCE, CHANGED, Changed, DESKTOP_INTERFACE, INTERFACE, Namespaces, READ_ALL,
};
use atomos_style::{Appearance, Scheme, ScrollBars};
use atomos_testkit::bus::{Bus, Service, answer};
use atomos_testkit::timeout::Timeout;
use atomos_view::time::MainLoop;
use atomos_view::{NodeElement, Phase, Property, Runtime, Signal, StateContext};

/// `entries` as an `a{sv}`.
fn dictionary(entries: Vec<(&str, Value)>) -> Value {
    Value::Array(Array::variant_dictionary(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value)),
    ))
}

/// `namespaces` as `ReadAll`'s `a{sa{sv}}`.
fn all(namespaces: Vec<(&str, Value)>) -> Value {
    let element = Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )));
    Value::Array(
        Array::dictionary(
            Type::String,
            element,
            namespaces
                .into_iter()
                .map(|(name, settings)| (Value::from(name), settings))
                .collect(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// `ReadAll`'s answer of `namespaces`, as the client reads it.
fn namespaces(namespaces: Vec<(&str, Value)>) -> Result<Namespaces, Error> {
    let call = Message::method_call("/c", "M")
        .and_then(|call| call.encode(std::num::NonZeroU32::MIN))
        .and_then(|bytes| Message::read(&bytes))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reply = Message::method_return(&call)
        .and_then(|reply| reply.with_body(vec![all(namespaces)]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Namespaces::read(&reply)
}

/// A change of `key` in `namespace` to `value`.
fn change(namespace: &str, key: &str, value: Value) -> Changed {
    Changed {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        value,
    }
}

/// The appearance the person's dark scheme, reduced motion, scroll bars
/// always shown and a pointer of 48 give.
const EVERY: Appearance = Appearance {
    scheme: Scheme::Dark,
    reduced_motion: true,
    scroll_bars: ScrollBars::Always,
    cursor_size: 48,
};

/// The two namespaces of [`EVERY`].
fn every() -> Vec<(&'static str, Value)> {
    vec![
        (
            APPEARANCE,
            dictionary(vec![
                ("color-scheme", Value::Uint32(1)),
                ("reduced-motion", Value::Uint32(1)),
            ]),
        ),
        (
            DESKTOP_INTERFACE,
            dictionary(vec![
                ("cursor-size", Value::Int32(48)),
                ("overlay-scrolling", Value::Boolean(false)),
            ]),
        ),
    ]
}

/// The appearance is read from both namespaces by their keys' types,
/// GNOME's default of each part they do not say; a preferred light scheme
/// and no preference are both light; a key of another type is refused.
///
/// Verifies: R20.10, R23.10. Technique: partition (every part said, none, each scheme, a key of another type). Oracle: the Settings portal's specification and GNOME's schema.
#[test]
fn the_appearance_is_read_from_both_namespaces() {
    let read_of = |answered: Vec<(&str, Value)>| {
        read(&namespaces(answered).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
    };
    assert_eq!(read_of(Vec::new()), Ok(Appearance::DEFAULT));
    assert_eq!(read_of(every()), Ok(EVERY));
    for (scheme, read_as) in [(0, Scheme::Light), (2, Scheme::Light), (1, Scheme::Dark)] {
        assert_eq!(
            read_of(vec![(
                APPEARANCE,
                dictionary(vec![("color-scheme", Value::Uint32(scheme))])
            )])
            .map(|read| read.scheme),
            Ok(read_as)
        );
    }
    assert!(matches!(
        read_of(vec![(
            APPEARANCE,
            dictionary(vec![("reduced-motion", Value::from("yes"))])
        )]),
        Err(Error::Kind { .. })
    ));
    assert!(matches!(
        read_of(vec![(
            DESKTOP_INTERFACE,
            dictionary(vec![("cursor-size", Value::from("large"))])
        )]),
        Err(Error::Kind { .. })
    ));
}

/// One change sets its one part: each key of both namespaces, the
/// pointer's size back to GNOME's where it is said out of bounds; a key or
/// a namespace the appearance has no part of changes nothing; a value of
/// another type is refused.
///
/// Verifies: R20.10, R23.10. Technique: partition (each key, another key, another namespace, another type). Oracle: specification.
#[test]
fn one_change_sets_its_one_part() {
    let from = Appearance::DEFAULT;
    let cases = [
        (
            change(APPEARANCE, "color-scheme", Value::Uint32(1)),
            Appearance {
                scheme: Scheme::Dark,
                ..from
            },
        ),
        (
            change(APPEARANCE, "reduced-motion", Value::Uint32(1)),
            Appearance {
                reduced_motion: true,
                ..from
            },
        ),
        (
            change(DESKTOP_INTERFACE, "cursor-size", Value::Int32(64)),
            Appearance {
                cursor_size: 64,
                ..from
            },
        ),
        (
            change(
                DESKTOP_INTERFACE,
                "overlay-scrolling",
                Value::Boolean(false),
            ),
            Appearance {
                scroll_bars: ScrollBars::Always,
                ..from
            },
        ),
        (change(APPEARANCE, "accent-color", Value::Uint32(1)), from),
        (
            change("org.gnome.desktop.sound", "color-scheme", Value::Uint32(1)),
            from,
        ),
    ];
    for (change, expected) in cases {
        assert_eq!(changed(from, &change), Ok(expected), "{change:?}");
    }
    assert_eq!(
        changed(
            EVERY,
            &change(DESKTOP_INTERFACE, "cursor-size", Value::Int32(-1))
        ),
        Ok(Appearance {
            cursor_size: Appearance::DEFAULT.cursor_size,
            ..EVERY
        })
    );
    assert!(matches!(
        changed(
            from,
            &change(APPEARANCE, "color-scheme", Value::from("dark"))
        ),
        Err(Error::Kind { .. })
    ));
}

/// A window's node.
struct Surface;

impl atomos_view::Kind for Surface {
    const WORD: &'static str = "surface";
}

/// Its background, of the scheme: drawn again alone when it changes.
struct Background;

impl Property for Background {
    type Value = String;
    const WORD: &'static str = "background";
    const PHASE: Phase = Phase::Paint;
}

/// Its scroll bars, which take room beside the content where they always
/// show: laid out again when they change.
struct Bars;

impl Property for Bars {
    type Value = String;
    const WORD: &'static str = "bars";
    const PHASE: Phase = Phase::Layout;
}

/// A window drawn in its appearance.
fn window(
    view: &mut StateContext<'_, Signal<Appearance>>,
) -> Result<NodeElement, atomos_view::Error> {
    let appearance = *view.state();
    let appearance = *view.read(appearance)?;
    Ok(NodeElement::new(Surface)
        .set(Background, format!("{:?}", appearance.scheme))
        .set(Bars, format!("{:?}", appearance.scroll_bars)))
}

/// A window of its own loop, drawn in the default appearance, whose
/// connection to `bus` asks the portal.
fn followed_window(bus: &Bus) -> (MainLoop<Signal<Appearance>>, Dispatcher, Portal) {
    let runtime = Runtime::new(|signals| signals.add(Appearance::DEFAULT));
    let mut main_loop = MainLoop::new(runtime, Arc::new(Monotonic))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    main_loop
        .mount((), window)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let handle = main_loop.loop_handle();
    let dispatcher = Dispatcher::on_bus(bus.connect(), &handle, |_| {})
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let portal = Portal::new(&dispatcher, &handle)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (main_loop, dispatcher, portal)
}

/// Turns of the loop until `done` holds of the appearance shown, each
/// waiting for the answer's bound at most: the flushes they made.
fn until_shown(
    main_loop: &mut MainLoop<Signal<Appearance>>,
    done: impl Fn(Appearance) -> bool,
) -> Vec<atomos_view::Flushed> {
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    let mut flushed = Vec::new();
    while !done(appearance(main_loop)) {
        assert!(!bound.passed(), "not within the answer's bound");
        let turned = main_loop
            .turn(Some(bound.left()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        flushed.extend(turned.flushed);
    }
    flushed
}

/// The appearance the window shows.
fn appearance(main_loop: &MainLoop<Signal<Appearance>>) -> Appearance {
    let signal = *main_loop.runtime().state();
    *main_loop
        .runtime()
        .read(signal)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `SettingChanged` of `key` in `namespace` to `value`, as the portal
/// says it.
fn setting_changed(namespace: &str, key: &str, value: Value) -> Message {
    Message::signal(PATH, INTERFACE, CHANGED)
        .and_then(|signal| {
            signal.with_body(vec![
                namespace.into(),
                key.into(),
                Value::Variant(Box::new(value)),
            ])
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the flushes changed, by phase: paint, layout, structure.
fn phases(flushed: &[atomos_view::Flushed]) -> (usize, usize, usize) {
    flushed
        .iter()
        .fold((0, 0, 0), |(paint, layout, structure), flushed| {
            (
                paint + flushed.counts.paint,
                layout + flushed.counts.layout,
                structure + flushed.counts.structure,
            )
        })
}

/// A window follows the portal: dark at its first answer, light again at a
/// change, each repainting the window without laying it out again; scroll
/// bars that always show lay it out; a change that leaves the appearance
/// as it is runs nothing.
///
/// Verifies: R20.10, R23.10. Technique: scenario on a bus of the test's own. Oracle: specification.
#[test]
fn a_window_follows_the_portal_and_a_dark_change_only_repaints() {
    let bus = Bus::start("appearance");
    let portal_service = Service::start(&bus, &[NAME], |call: &Message| {
        match call.member().map(AsRef::as_ref) {
            Some(READ_ALL) => vec![answer(
                call,
                vec![all(vec![(
                    APPEARANCE,
                    dictionary(vec![("color-scheme", Value::Uint32(1))]),
                )])],
            )],
            _ => Vec::new(),
        }
    });
    let (mut main_loop, _dispatcher, portal) = followed_window(&bus);
    let told = Rc::new(RefCell::new(Vec::new()));
    let telling = Rc::clone(&told);
    let signal = *main_loop.runtime().state();
    let followed = follow(&portal, &main_loop, signal, move |error| {
        telling.borrow_mut().push(atomos_error::said(error));
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(format!("{followed:?}"), "Followed { .. }");
    let dark = until_shown(&mut main_loop, |shown| shown.scheme == Scheme::Dark);
    assert_eq!(phases(&dark), (1, 0, 0));
    portal_service.send(setting_changed(
        APPEARANCE,
        "color-scheme",
        Value::Uint32(2),
    ));
    let light = until_shown(&mut main_loop, |shown| shown.scheme == Scheme::Light);
    assert_eq!(phases(&light), (1, 0, 0));
    portal_service.send(setting_changed(
        DESKTOP_INTERFACE,
        "overlay-scrolling",
        Value::Boolean(false),
    ));
    let always = until_shown(&mut main_loop, |shown| {
        shown.scroll_bars == ScrollBars::Always
    });
    assert_eq!(phases(&always), (0, 1, 0));
    // The same value again, then one of another type: nothing runs, and the
    // second is told.
    portal_service.send(setting_changed(
        DESKTOP_INTERFACE,
        "overlay-scrolling",
        Value::Boolean(false),
    ));
    portal_service.send(setting_changed(
        APPEARANCE,
        "color-scheme",
        Value::from("dark"),
    ));
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    let mut again = Vec::new();
    while told.borrow().is_empty() {
        assert!(!bound.passed(), "not within the answer's bound");
        again.extend(
            main_loop
                .turn(Some(bound.left()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .flushed,
        );
    }
    assert_eq!(phases(&again), (0, 0, 0));
    assert_eq!(
        appearance(&main_loop),
        Appearance {
            scroll_bars: ScrollBars::Always,
            ..Appearance::DEFAULT
        }
    );
}

/// A portal whose answer the window cannot read is told, and the window
/// keeps the default appearance.
///
/// Verifies: R20.10, R23.10. Technique: fault-injection. Oracle: specification.
#[test]
fn an_answer_the_window_cannot_read_is_told_and_the_default_kept() {
    let bus = Bus::start("appearance-malformed");
    let _portal_service = Service::start(&bus, &[NAME], |call: &Message| {
        match call.member().map(AsRef::as_ref) {
            Some(READ_ALL) => vec![answer(
                call,
                vec![all(vec![(
                    APPEARANCE,
                    dictionary(vec![("color-scheme", Value::from("dark"))]),
                )])],
            )],
            _ => Vec::new(),
        }
    });
    let (mut main_loop, _dispatcher, portal) = followed_window(&bus);
    let told = Rc::new(RefCell::new(Vec::new()));
    let telling = Rc::clone(&told);
    let signal = *main_loop.runtime().state();
    let _followed = follow(&portal, &main_loop, signal, move |error| {
        telling.borrow_mut().push(atomos_error::said(error));
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    while told.borrow().is_empty() {
        assert!(!bound.passed(), "not within the answer's bound");
        main_loop
            .turn(Some(bound.left()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    assert_eq!(told.borrow().len(), 1);
    assert_eq!(appearance(&main_loop), Appearance::DEFAULT);
}
