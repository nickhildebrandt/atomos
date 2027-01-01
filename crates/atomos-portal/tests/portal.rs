// SPDX-License-Identifier: Apache-2.0

//! The portal on a bus of the test's own, atomos's own broker -- the bus
//! the images run -- asked as a toolkit asks it: which portals there are and their versions,
//! the person's settings over the fixtures, a change of them said, a file
//! trashed by its descriptor, and every refusal of the D-Bus specification.

mod common;

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use atomos_dbus::connection::{Connection, Error, QUEUED_BYTES};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, INTROSPECTABLE, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::Recording;
use atomos_journal::message::portal::{
    PORTAL_FILE_NOT_TRASHED, PORTAL_FILE_TRASHED, PORTAL_SETTINGS_DATABASE_UNREAD,
    PORTAL_SETTINGS_DEFAULTS, PORTAL_SETTINGS_NOT_SERVED, PORTAL_TRASH_CALLER_UNKNOWN,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_portal::dconf::{self, Databases};
use atomos_portal::schemas;
use atomos_portal::service::{DCONF, INTROSPECTION, Portal};
use atomos_portal_interface::Direction;
use atomos_portal_interface::desktop::{NAME, PATH};
use atomos_portal_interface::{handle, request, session};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::bus::{Bus, PATIENCE, refusal};
use common::portal::{call, directory, fixture, places, running_in, said, serving, serving_after};

/// The Settings portal's interface.
const SETTINGS: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Settings");

/// The Trash portal's interface.
const TRASH: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Trash");

/// The one value of the answer to `call`.
fn answer(connection: &mut Connection, call: &Message) -> Value {
    let answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    answer.body().expect("a body")[0].clone()
}

/// The value of `key` in `namespace`, as `ReadOne` answers it.
fn read_one(connection: &mut Connection, namespace: &str, key: &str) -> Value {
    match answer(
        connection,
        &call(SETTINGS, "ReadOne", vec![namespace.into(), key.into()]),
    ) {
        Value::Variant(value) => *value,
        other => panic!("a variant, not {other:?}"),
    }
}

/// An array of strings.
fn strings(items: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            items.iter().map(|item| Value::from(*item)).collect(),
        )
        .expect("strings"),
    )
}

#[test]
fn a_toolkit_is_told_exactly_the_portals_served_and_their_versions() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let introspected = answer(&mut client, &call(INTROSPECTABLE, "Introspect", Vec::new()));
    assert_eq!(introspected, Value::from(INTROSPECTION));
    let version = |client: &mut Connection, interface: &str| {
        answer(
            client,
            &call(PROPERTIES, "Get", vec![interface.into(), "version".into()]),
        )
    };
    assert_eq!(
        version(&mut client, SETTINGS.word()),
        Value::Variant(Box::new(Value::Uint32(2)))
    );
    assert_eq!(
        version(&mut client, TRASH.word()),
        Value::Variant(Box::new(Value::Uint32(1)))
    );
    // GTK asks the version of each portal it would use, and uses none whose
    // version does not answer: the file chooser is not served yet.
    let chooser = call(
        PROPERTIES,
        "Get",
        vec![
            "org.freedesktop.portal.FileChooser".into(),
            "version".into(),
        ],
    );
    assert_eq!(
        refusal(&mut client, &chooser),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    let other = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "colour".into()],
    );
    assert_eq!(
        refusal(&mut client, &other),
        "org.freedesktop.DBus.Error.UnknownProperty"
    );
    let Value::Array(all) = answer(
        &mut client,
        &call(PROPERTIES, "GetAll", vec![TRASH.word().into()]),
    ) else {
        panic!("a dictionary")
    };
    assert_eq!(
        all.entry("version"),
        Some(&Value::Variant(Box::new(Value::Uint32(1))))
    );
    let none = call(
        PROPERTIES,
        "GetAll",
        vec!["org.freedesktop.portal.OpenURI".into()],
    );
    assert_eq!(
        refusal(&mut client, &none),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    let set = call(
        PROPERTIES,
        "Set",
        vec![
            SETTINGS.word().into(),
            "version".into(),
            Value::Variant(Box::new(Value::Uint32(9))),
        ],
    );
    assert_eq!(
        refusal(&mut client, &set),
        "org.freedesktop.DBus.Error.PropertyReadOnly"
    );
    bus.stop();
    assert_eq!(
        portal.join().expect("the portal ended"),
        Recording::default()
    );
}

#[test]
fn a_request_s_or_a_session_s_path_finds_no_object_while_no_asking_portal_is_served() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let element = handle::element(client.unique_name().as_ref()).expect("a unique name");
    for (root, interface) in [
        (request::ROOT, request::INTERFACE),
        (session::ROOT, session::INTERFACE),
    ] {
        // The path the client's own request or session would have.
        let path = format!("{root}/{element}/t1");
        for (interface, member) in [(interface, "Close"), (INTROSPECTABLE, "Introspect")] {
            let asked = Message::method_call(&path, member)
                .and_then(|call| call.with_interface(interface))
                .and_then(|call| call.with_destination(NAME.word()))
                .expect("a call");
            match client.call(&asked, PATIENCE) {
                Err(Error::Refused { name, text }) => {
                    assert_eq!(name, "org.freedesktop.DBus.Error.UnknownObject");
                    assert_eq!(text, format!("there is no object at {path}"));
                }
                other => panic!("refused, not {other:?}"),
            }
        }
    }
    bus.stop();
    assert_eq!(
        portal.join().expect("the portal ended"),
        Recording::default()
    );
}

#[test]
fn every_call_the_portal_does_not_serve_is_refused_by_its_name() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let elsewhere = Message::method_call("/org/freedesktop/portal/desktop/request", "Close")
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    assert_eq!(
        refusal(&mut client, &elsewhere),
        "org.freedesktop.DBus.Error.UnknownObject"
    );
    let interface = call(
        ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.FileChooser"),
        "OpenFile",
        Vec::new(),
    );
    assert_eq!(
        refusal(&mut client, &interface),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    let method = call(SETTINGS, "Write", Vec::new());
    assert_eq!(
        refusal(&mut client, &method),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    let arguments = call(SETTINGS, "ReadOne", vec!["only one".into()]);
    assert_eq!(
        refusal(&mut client, &arguments),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    // A call that leaves its interface out means the one that has its
    // method; one no interface has, none.
    let implied = Message::method_call(PATH, "ReadOne")
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| {
            call.with_body(vec!["org.freedesktop.appearance".into(), "contrast".into()])
        })
        .expect("a call");
    assert_eq!(
        answer(&mut client, &implied),
        Value::Variant(Box::new(Value::Uint32(0)))
    );
    let nothing = Message::method_call(PATH, "Nothing")
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    assert_eq!(
        refusal(&mut client, &nothing),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    // A call that asks for no answer gets none: tests/program.rs, whose
    // scripted bus sees every byte the portal writes.
    bus.stop();
    portal.join().expect("the portal ended");
}

#[test]
fn the_person_s_settings_are_read_as_gsettings_reads_them() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let interface = "org.gnome.desktop.interface";
    // The person's own values.
    assert_eq!(
        read_one(&mut client, interface, "color-scheme"),
        Value::from("prefer-dark")
    );
    assert_eq!(
        read_one(&mut client, interface, "font-name"),
        Value::from("Cantarell 12")
    );
    assert_eq!(
        read_one(&mut client, interface, "cursor-size"),
        Value::Int32(32)
    );
    // An alias put in its target's place; a value out of its range, the
    // default; a value the site locks, the site's.
    assert_eq!(
        read_one(&mut client, interface, "gtk-key-theme"),
        Value::from("Emacs")
    );
    assert_eq!(
        read_one(&mut client, interface, "text-scaling-factor"),
        Value::Double(1.0)
    );
    assert_eq!(
        read_one(&mut client, interface, "enable-animations"),
        Value::Boolean(true)
    );
    // Defaults: the one for the desktop named, and the schema's.
    assert_eq!(
        read_one(&mut client, interface, "gtk-theme"),
        Value::from("Adwaita-dark")
    );
    assert_eq!(
        read_one(&mut client, interface, "clock-format"),
        Value::from("24h")
    );
    assert_eq!(
        read_one(&mut client, interface, "toolkit-accessibility"),
        strings(&[])
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

#[test]
fn the_appearance_is_derived_and_a_toolkit_s_question_answered_whole() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let interface = "org.gnome.desktop.interface";
    // The appearance, derived: dark, purple, the close button alone at the
    // end, the desktop's.
    let appearance = "org.freedesktop.appearance";
    assert_eq!(
        read_one(&mut client, appearance, "color-scheme"),
        Value::Uint32(1)
    );
    assert_eq!(
        read_one(&mut client, appearance, "contrast"),
        Value::Uint32(0)
    );
    assert_eq!(
        read_one(&mut client, appearance, "reduced-motion"),
        Value::Uint32(0)
    );
    assert_eq!(
        read_one(&mut client, appearance, "accent-color"),
        Value::Struct(vec![
            Value::Double(f64::from(0x91_u8) / 255.0),
            Value::Double(f64::from(0x41_u8) / 255.0),
            Value::Double(f64::from(0xac_u8) / 255.0),
        ])
    );
    assert_eq!(
        read_one(&mut client, appearance, "button-placement"),
        Value::Struct(vec![strings(&[]), strings(&["close"])])
    );
    // `Read`, the old method, answers in two variants.
    let read = call(SETTINGS, "Read", vec![appearance.into(), "contrast".into()]);
    assert_eq!(
        answer(&mut client, &read),
        Value::Variant(Box::new(Value::Variant(Box::new(Value::Uint32(0)))))
    );
    // A schema of the person's that apps have no need of is not served.
    let background = call(
        SETTINGS,
        "ReadOne",
        vec!["org.gnome.desktop.background".into(), "picture-uri".into()],
    );
    assert_eq!(
        refusal(&mut client, &background),
        "org.freedesktop.portal.Error.NotFound"
    );
    let old = call(SETTINGS, "Read", vec![interface.into(), "nothing".into()]);
    assert_eq!(
        refusal(&mut client, &old),
        "org.freedesktop.portal.Error.NotFound"
    );
    // GTK's own question: every org.gnome namespace and the appearance.
    let Value::Array(all) = answer(
        &mut client,
        &call(
            SETTINGS,
            "ReadAll",
            vec![strings(&["org.gnome.*", appearance])],
        ),
    ) else {
        panic!("a dictionary")
    };
    let namespaces: Vec<&str> = all
        .items()
        .iter()
        .filter_map(|item| match item {
            Value::DictEntry(entry) => entry.0.string(),
            _ => None,
        })
        .collect();
    assert_eq!(
        namespaces,
        [
            "org.freedesktop.appearance",
            "org.gnome.desktop.a11y.interface",
            "org.gnome.desktop.interface",
            "org.gnome.desktop.wm.preferences"
        ]
    );
    bus.stop();
    assert_eq!(
        portal.join().expect("the portal ended"),
        Recording::default()
    );
}

/// A connection to `bus` that holds dconf's name, as dconf's service does.
fn dconf_service(bus: &Bus) -> Connection {
    let mut service = bus.connect();
    assert_eq!(
        service
            .request_name(
                const { ReverseDomainName::standard(Standard::Dconf, DCONF) },
                4,
                PATIENCE,
            )
            .expect("asked"),
        1,
        "it holds dconf's name"
    );
    service
}

#[test]
fn a_change_dconf_says_is_said_once_for_each_value_that_differs() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    let database = places.dconf.config.join("dconf/user");
    // dconf's service, there before the portal follows it.
    let mut dconf = dconf_service(&bus);
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let changed = MatchRule::new()
        .kind(Kind::Signal)
        .interface(SETTINGS.word())
        .and_then(|rule| rule.member("SettingChanged"))
        .expect("a rule");
    client.add_match(&changed, PATIENCE).expect("matched");
    // The person chose the light scheme: dconf's service wrote, and said so.
    std::fs::copy(fixture("changed.db"), &database).expect("written");
    dconf.send(&notice(), PATIENCE).expect("sent");
    let mut said = Vec::new();
    while said.len() < 2 {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a signal in time");
        if message
            .member()
            .is_some_and(|member| **member == *"SettingChanged")
        {
            said.push(message.body().expect("a body").to_vec());
        }
    }
    assert_eq!(
        said,
        [
            vec![
                Value::from("org.freedesktop.appearance"),
                Value::from("color-scheme"),
                Value::Variant(Box::new(Value::Uint32(2)))
            ],
            vec![
                Value::from("org.gnome.desktop.interface"),
                Value::from("color-scheme"),
                Value::Variant(Box::new(Value::from("prefer-light")))
            ],
        ]
    );
    // Said again with nothing changed, nothing is said: the next message is
    // the answer to a call made after the notice.
    dconf.send(&notice(), PATIENCE).expect("sent");
    let version = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "version".into()],
    );
    assert_eq!(
        answer(&mut client, &version),
        Value::Variant(Box::new(Value::Uint32(2)))
    );
    assert!(
        client
            .receive(std::time::Duration::ZERO)
            .expect("received")
            .is_none()
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

/// The marker of the portal's word that a flood was let go.
const LET_GO: &str = " message(s) were let go while the portal waited for an answer; who holds dconf's name is asked again and the settings read again";

/// More than `portal`'s connection keeps while a call of its waits, sent
/// to it by a client of `bus`; returns once the bus has handed it all on.
fn flood(bus: &Bus, portal: &Connection) {
    let mut flooding = bus.connect();
    let portal_s = portal.unique_name().to_string();
    let large = Value::from("x".repeat(1 << 20));
    for _ in 0..17 {
        let signal = Message::signal("/a", atomos_namespace::name!("Test"), "Said")
            .and_then(|signal| signal.with_destination(&portal_s))
            .and_then(|signal| signal.with_body(vec![large.clone()]))
            .expect("a signal");
        flooding.send(&signal, PATIENCE).expect("sent");
    }
    flooding
        .name_owner("org.freedesktop.DBus", PATIENCE)
        .expect("the bus answered");
}

/// Verifies: REQ-BUS-3. Technique: fault-injection. Oracle: specification.
///
/// dconf's service takes its name behind a client's flood, all of it come
/// while a call of the portal's waits, more than the connection keeps:
/// whatever of it was let go -- the bus's word of the change among it, or
/// not --, the portal asks who holds the name again, says so, and heeds
/// the new holder's notice.
#[test]
fn a_holder_that_came_behind_a_flood_is_heeded_once_the_portal_asks_again() {
    // Room for the whole flood: the bus lets a lone sender fill a quarter
    // of a receiver's outbox and passes over the rest (decision 0240), so
    // eight times what the portal keeps, a quarter of it twice that.
    let mut bus = Bus::configured(
        "portal-flood",
        atomos_testkit::bus::Configuration::session().outbox_budget(8 * QUEUED_BYTES),
    );
    let home = directory();
    let places = places(home.path());
    let database = places.dconf.config.join("dconf/user");
    let mut journal = Vec::new();
    let portal = Portal::new(places, &mut journal);
    let mut connection = bus.connect();
    let mut portal = portal
        .follow(&mut connection, &mut journal)
        .unwrap_or_else(|error| panic!("following dconf: {}", atomos_error::said(&error)));
    // More than the connection keeps while a call waits, then dconf's
    // arrival behind it.
    flood(&bus, &connection);
    let mut dconf = dconf_service(&bus);
    assert_eq!(
        connection.request_name(NAME, 4, PATIENCE).expect("asked"),
        1,
        "the portal holds its name"
    );
    let serving = std::thread::spawn(move || {
        portal
            .serve(&mut connection, &mut journal)
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        String::from_utf8(journal).expect("text")
    });
    let mut client = bus.connect();
    let changed = MatchRule::new()
        .kind(Kind::Signal)
        .interface(SETTINGS.word())
        .and_then(|rule| rule.member("SettingChanged"))
        .expect("a rule");
    client.add_match(&changed, PATIENCE).expect("matched");
    // The portal answers once it asked again and read the settings again
    // after the flood: the write comes after that reread, not during it.
    assert_eq!(
        read_one(&mut client, "org.freedesktop.appearance", "color-scheme"),
        Value::Uint32(1)
    );
    std::fs::copy(fixture("changed.db"), &database).expect("written");
    dconf.send(&notice(), PATIENCE).expect("sent");
    // The bus's own word of the client's name comes first; the portal's
    // reread says both settings the write changed, and has said all once
    // the second came -- the bus stopped only then, not while it sends.
    let mut said = 0;
    while said < 2 {
        let heard = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a signal in time");
        if heard
            .member()
            .is_some_and(|member| **member == *"SettingChanged")
        {
            said += 1;
        }
    }
    bus.stop();
    let said = serving.join().expect("the portal ended");
    assert!(said.contains(LET_GO), "{said}");
}

/// In an Arabic and in a Hebrew session, whose languages GTK writes right to
/// left and whose header bars it lays out from the right, the close button
/// leads (`close:`): there it stands at the window's top right, as it
/// trails at the top right in a language written left to right -- the
/// vendor's default for the desktop named (`appmenu:minimize,close`)
/// reaching no app in either.
///
/// Verifies: R21.7, R23.1 (D-20261223-0742, "the close button always top
/// right"). Technique: partition (Arabic, Hebrew). Oracle: specification.
#[test]
fn in_an_arabic_or_hebrew_session_the_close_button_leads_at_the_right() {
    for locale in ["ar_EG.UTF-8", "he_IL.UTF-8"] {
        let mut bus = Bus::start("portal");
        let home = directory();
        let mut places = places(home.path());
        places.direction = Direction::of_locale(locale);
        let portal = serving(&bus, places);
        let mut client = bus.connect();
        assert_eq!(
            read_one(
                &mut client,
                "org.gnome.desktop.wm.preferences",
                "button-layout"
            ),
            Value::from("close:"),
            "{locale}"
        );
        assert_eq!(
            read_one(
                &mut client,
                "org.freedesktop.appearance",
                "button-placement"
            ),
            Value::Struct(vec![strings(&["close"]), strings(&[])]),
            "{locale}"
        );
        bus.stop();
        portal.join().expect("the portal ended");
    }
}

/// The window's controls are the desktop's, whatever is set: the default
/// the vendor gives the desktop named (`appmenu:minimize,close`) reaches
/// no app, and the person's own write of another layout, told by dconf,
/// is said to none and read back as the desktop's.
///
/// Verifies: R21.7, R23.1 (D-20261223-0742). Technique: partition (a
/// vendor's default for the desktop, the person's value), state
/// transition (a write told). Oracle: specification.
#[test]
fn the_window_s_controls_are_the_desktop_s_whatever_is_set() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    let database = places.dconf.config.join("dconf/user");
    let mut dconf = dconf_service(&bus);
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let windows = "org.gnome.desktop.wm.preferences";
    let appearance = "org.freedesktop.appearance";
    let placement = Value::Struct(vec![strings(&[]), strings(&["close"])]);
    assert_eq!(
        read_one(&mut client, windows, "button-layout"),
        Value::from(":close")
    );
    assert_eq!(
        read_one(&mut client, appearance, "button-placement"),
        placement
    );
    let changed = MatchRule::new()
        .kind(Kind::Signal)
        .interface(SETTINGS.word())
        .and_then(|rule| rule.member("SettingChanged"))
        .expect("a rule");
    client.add_match(&changed, PATIENCE).expect("matched");
    // The person chose the light scheme and put the close button first,
    // then the others: dconf's service wrote both, and said so.
    std::fs::copy(fixture("changed.db"), &database).expect("written");
    dconf
        .send(
            &notice_of(
                "/org/gnome/desktop/",
                &["interface/color-scheme", "wm/preferences/button-layout"],
            ),
            PATIENCE,
        )
        .expect("sent");
    // Everything said before the answer to a call made after the notice:
    // the scheme, twice, the write read; the buttons, never.
    let version = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "version".into()],
    );
    let mut said = Vec::new();
    while said.len() < 2 {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a signal in time");
        if message
            .member()
            .is_some_and(|member| **member == *"SettingChanged")
        {
            said.push(message.body().expect("a body")[..2].to_vec());
        }
    }
    assert_eq!(
        answer(&mut client, &version),
        Value::Variant(Box::new(Value::Uint32(2)))
    );
    while let Some(message) = client.receive(std::time::Duration::ZERO).expect("received") {
        said.push(message.body().expect("a body")[..2].to_vec());
    }
    assert_eq!(
        said,
        [
            vec![Value::from(appearance), Value::from("color-scheme")],
            vec![
                Value::from("org.gnome.desktop.interface"),
                Value::from("color-scheme")
            ],
        ]
    );
    assert_eq!(
        read_one(&mut client, windows, "button-layout"),
        Value::from(":close")
    );
    assert_eq!(
        read_one(&mut client, appearance, "button-placement"),
        placement
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

#[test]
fn only_the_holder_of_dconf_s_name_makes_the_portal_read_again() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    let database = places.dconf.config.join("dconf/user");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let changed = MatchRule::new()
        .kind(Kind::Signal)
        .interface(SETTINGS.word())
        .and_then(|rule| rule.member("SettingChanged"))
        .expect("a rule");
    client.add_match(&changed, PATIENCE).expect("matched");
    std::fs::copy(fixture("changed.db"), &database).expect("written");
    // A stranger's notice, broadcast -- which the bus does not even hand
    // the portal -- and sent to the portal: passed over, the change not
    // read -- the next message is the answer to a call.
    let mut stranger = bus.connect();
    stranger.send(&notice(), PATIENCE).expect("sent");
    let sent_to = notice()
        .with_destination(NAME.word())
        .expect("a notice to the portal");
    stranger.send(&sent_to, PATIENCE).expect("sent");
    // A stranger that says, as the bus would, that dconf's name is its own:
    // not the bus, so not believed, and its notice still a stranger's.
    let forged = Message::signal(atomos_dbus::specified::BUS_PATH, BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_destination(NAME.word()))
        .and_then(|signal| {
            signal.with_body(vec![
                DCONF.into(),
                "".into(),
                stranger.unique_name().to_string().into(),
            ])
        })
        .expect("a forged signal");
    stranger.send(&forged, PATIENCE).expect("sent");
    stranger.send(&sent_to, PATIENCE).expect("sent");
    let version = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "version".into()],
    );
    nothing_said(&mut client, &version);
    // dconf's service, started after the portal followed it: its notice
    // is heeded, the two values that differ said.
    let mut dconf = dconf_service(&bus);
    dconf.send(&notice(), PATIENCE).expect("sent");
    for _ in 0..2 {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a signal in time");
        assert!(
            message
                .member()
                .is_some_and(|member| **member == *"SettingChanged"),
            "{message:?}"
        );
    }
    // Its name let go, still connected: its notice is a stranger's.
    let release = Message::method_call(atomos_dbus::specified::BUS_PATH, "ReleaseName")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination("org.freedesktop.DBus"))
        .and_then(|call| call.with_body(vec![DCONF.into()]))
        .expect("a call");
    dconf.call(&release, PATIENCE).expect("released");
    std::fs::copy(fixture("user.db"), &database).expect("written back");
    let to_the_portal = notice()
        .with_destination(NAME.word())
        .expect("a notice to the portal");
    dconf.send(&to_the_portal, PATIENCE).expect("sent");
    nothing_said(&mut client, &version);
    bus.stop();
    portal.join().expect("the portal ended");
}

/// `call` answered with the Settings portal's version, and no
/// `SettingChanged` before the answer: had the portal read the settings
/// again on a notice sent before `call`, it would have said so first.
fn nothing_said(client: &mut Connection, call: &Message) {
    assert_eq!(
        answer(client, call),
        Value::Variant(Box::new(Value::Uint32(2)))
    );
    while let Some(came) = client.receive(std::time::Duration::ZERO).expect("received") {
        assert!(
            came.member()
                .is_none_or(|member| **member != *"SettingChanged"),
            "{came:?}"
        );
    }
}

#[test]
fn a_write_before_the_portal_follows_dconf_is_read_once_it_does() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    let database = places.dconf.config.join("dconf/user");
    // The person chose the light scheme after the portal read the dark one,
    // before it asked the bus for dconf's notices.
    let portal = serving_after(&bus, places, || {
        std::fs::copy(fixture("changed.db"), &database).expect("written");
    });
    let mut client = bus.connect();
    assert_eq!(
        read_one(&mut client, "org.freedesktop.appearance", "color-scheme"),
        Value::Uint32(2)
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

/// dconf's notice that it wrote the person's color scheme.
fn notice() -> Message {
    notice_of("/org/gnome/desktop/interface/color-scheme", &[""])
}

/// dconf's notice of a write of the keys `changes` under `prefix`, as its
/// service says it of the person's database.
fn notice_of(prefix: &str, changes: &[&str]) -> Message {
    Message::signal(
        "/ca/desrt/dconf/Writer/user",
        ReverseDomainName::standard(Standard::Dconf, "ca.desrt.dconf.Writer"),
        "Notify",
    )
    .and_then(|notice| notice.with_body(vec![prefix.into(), strings(changes), "".into()]))
    .expect("a notice")
}

#[test]
fn a_database_that_cannot_be_read_holds_nothing_the_site_s_is_kept_and_said() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    // A truncated person's database, in front of the site's with its lock.
    let user = places.dconf.config.join("dconf/user");
    let whole = std::fs::read(&user).expect("read");
    std::fs::write(&user, &whole[..whole.len() / 2]).expect("truncated");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let mut dconf = dconf_service(&bus);
    let interface = "org.gnome.desktop.interface";
    // The person's values are gone: the schemas' defaults.
    assert_eq!(
        read_one(&mut client, "org.freedesktop.appearance", "color-scheme"),
        Value::Uint32(0)
    );
    let font = vec![interface.into(), "font-name".into()];
    assert_eq!(
        answer(&mut client, &call(SETTINGS, "ReadOne", font)),
        Value::Variant(Box::new(Value::from("Adwaita Sans 11")))
    );
    // The site's are kept: its value, and the one it locks.
    assert_eq!(
        read_one(&mut client, interface, "cursor-size"),
        Value::Int32(48)
    );
    assert_eq!(
        read_one(&mut client, interface, "enable-animations"),
        Value::Boolean(true)
    );
    // Read again, still damaged: not said again.
    dconf.send(&notice(), PATIENCE).expect("sent");
    let version = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "version".into()],
    );
    nothing_said(&mut client, &version);
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    // Said once, at warning, naming the person's database by its role in
    // the profile, never by its path below the home (CONTRIBUTING §12d).
    let unread = journal.of(&PORTAL_SETTINGS_DATABASE_UNREAD);
    assert_eq!(unread.len(), 1, "{journal:?}");
    assert_eq!(unread[0].priority, atomos_journal::Priority::Warning);
    assert!(
        unread[0].text.starts_with(
            "a dconf database is read as empty: the dconf database user-db:user is damaged: "
        ),
        "{journal:?}"
    );
}

#[test]
fn a_profile_that_cannot_be_read_is_served_as_the_defaults_and_said() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let places = places(home.path());
    std::fs::write(
        places.dconf.system.join("profile/user"),
        "user-db:user\nservice-db:elsewhere\n",
    )
    .expect("written");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    assert_eq!(
        read_one(&mut client, "org.gnome.desktop.interface", "cursor-size"),
        Value::Int32(24)
    );
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert!(
        said(&journal, &PORTAL_SETTINGS_DEFAULTS)
            .iter()
            .any(|text| text.contains("\"service-db:elsewhere\"")),
        "{journal:?}"
    );
}

#[test]
fn without_its_schemas_the_settings_portal_is_not_served_at_all() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    places.schemas = home.path().join("nothing");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let introspected = answer(&mut client, &call(INTROSPECTABLE, "Introspect", Vec::new()));
    assert_eq!(
        introspected,
        Value::from(atomos_portal::service::WITHOUT_SETTINGS)
    );
    assert!(!atomos_portal::service::WITHOUT_SETTINGS.contains(SETTINGS.word()));
    let version = call(
        PROPERTIES,
        "Get",
        vec![SETTINGS.word().into(), "version".into()],
    );
    assert_eq!(
        refusal(&mut client, &version),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    let font = vec!["org.gnome.desktop.interface".into(), "font-name".into()];
    assert_eq!(
        refusal(&mut client, &call(SETTINGS, "ReadOne", font)),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    let all = call(SETTINGS, "ReadAll", vec![strings(&[])]);
    assert_eq!(
        refusal(&mut client, &all),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    // dconf's own notice changes nothing, and the Trash portal is served.
    let mut dconf = dconf_service(&bus);
    dconf.send(&notice(), PATIENCE).expect("sent");
    let trash = call(
        PROPERTIES,
        "Get",
        vec![TRASH.word().into(), "version".into()],
    );
    assert_eq!(
        answer(&mut client, &trash),
        Value::Variant(Box::new(Value::Uint32(1)))
    );
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        journal.said().first(),
        Some(&PORTAL_SETTINGS_NOT_SERVED.id),
        "{journal:?}"
    );
    assert!(
        said(&journal, &PORTAL_SETTINGS_NOT_SERVED)
            .iter()
            .any(|text| text.contains("nothing could not be read")),
        "{journal:?}"
    );
}

/// A file named `name` in `home`'s documents, holding `text`.
fn document(home: &std::path::Path, name: &str) -> std::path::PathBuf {
    let documents = home.join("Documents");
    std::fs::create_dir_all(&documents).expect("made");
    let path = documents.join(name);
    std::fs::write(&path, "text").expect("written");
    path
}

/// `TrashFile` of `file`: its result.
fn trash_file(client: &mut Connection, file: OwnedFd) -> Value {
    let call = call(TRASH, "TrashFile", vec![Value::UnixFd(0)]).with_fds(vec![file]);
    answer(client, &call)
}

/// Verifies: REQ-SEC-250. Technique: scenario -- a document of a rare
/// word's name trashed twice, the second numbered in the trash. Oracle:
/// the Trash specification 1.0 (its place and record), and the journal's
/// content rule (D-20261225-0413 as the coordinator reads it): the entry
/// says who trashed a file, and no word of the file's name stands in any
/// entry.
#[test]
fn a_file_handed_over_is_moved_to_the_person_s_trash_with_its_record() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let path = document(home.path(), "quillwort one.pdf");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(1));
    let trash = home.path().join(".local/share/Trash");
    assert!(!path.exists());
    assert_eq!(
        std::fs::read_to_string(trash.join("files/quillwort one.pdf")).expect("there"),
        "text"
    );
    let record =
        std::fs::read_to_string(trash.join("info/quillwort one.pdf.trashinfo")).expect("a record");
    let escaped = path.display().to_string().replace(' ', "%20");
    assert!(
        record.starts_with(&format!("[Trash Info]\nPath={escaped}\nDeletionDate=")),
        "{record}"
    );
    // A second of the name is numbered.
    let again = document(home.path(), "quillwort one.pdf");
    let file = std::fs::File::open(&again).expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(1));
    assert!(trash.join("files/quillwort one (2).pdf").exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    // Each trashing is said by the app and the act alone, never by the
    // file's name: no document's name enters the journal
    // (D-20261230-0006-2). Breaker: the name said beside them.
    assert_eq!(
        said(&journal, &PORTAL_FILE_TRASHED),
        ["the host trashed a file", "the host trashed a file"],
        "{journal:?}"
    );
    let named: Vec<&str> = journal
        .entries
        .iter()
        .flat_map(|entry| {
            std::iter::once(entry.text.as_str())
                .chain(entry.fields.iter().map(|(_, value)| value.as_str()))
        })
        .filter(|said| {
            ["quillwort", ".pdf", "Documents"]
                .iter()
                .any(|part| said.contains(part))
        })
        .collect();
    assert_eq!(named, Vec::<&str>::new(), "{journal:?}");
}

#[test]
fn a_file_that_cannot_be_told_or_removed_is_not_trashed_and_said() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    // Opened for writing alone.
    let path = document(home.path(), "a");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(0));
    // Its name taken away after it was opened, another name kept: the
    // kernel says the name it was opened by, which is no longer it.
    let file = std::fs::File::open(&path).expect("opened");
    let kept = home.path().join("Documents/b");
    atomos_testkit::links::hard(&path, &kept).expect("linked");
    std::fs::remove_file(&path).expect("removed");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(0));
    assert_eq!(std::fs::read_to_string(&kept).expect("still there"), "text");
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    // The app, the act and the cause by its kind, the whole text: the
    // file's name and its directory's path never said (D-20261230-0006-2).
    // Breaker: the path said beside them.
    assert_eq!(
        said(&journal, &PORTAL_FILE_NOT_TRASHED),
        [
            "the host asked to trash a file, and it was not: the descriptor is opened for \
             writing alone",
            "the host asked to trash a file, and it was not: the file is no longer the one \
             handed over, or its directory cannot be opened",
        ],
        "{journal:?}"
    );
}

/// Verifies: the journal keeps no person's file name (§12d, archreview
/// coretech-r28): a file trashed, one whose name is no longer it, and one
/// the trash cannot take are each said without the file's name.
/// Technique: equivalence partitioning -- taken, refused by the portal,
/// refused by the trash. Oracle: a rare word in each name is in no entry
/// at any level.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn no_journal_entry_names_a_person_s_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let taken = document(home.path(), "xylophonic-taken");
    let file = std::fs::File::open(&taken).expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(1));
    let moved = document(home.path(), "xylophonic-moved");
    let file = std::fs::File::open(&moved).expect("opened");
    // Its name taken away, another kept: the kernel says the name it was
    // opened by, which is no longer it.
    atomos_testkit::links::hard(&moved, home.path().join("Documents/kept")).expect("linked");
    std::fs::remove_file(&moved).expect("removed");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(0));
    let info = home.path().join(".local/share/Trash/info");
    std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o500)).expect("closed");
    let refused = document(home.path(), "xylophonic-refused");
    let file = std::fs::File::open(&refused).expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(0));
    std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o700)).expect("opened");
    assert!(refused.exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(&journal, &PORTAL_FILE_TRASHED),
        ["the host trashed a file"],
        "{journal:?}"
    );
    assert_eq!(
        said(&journal, &PORTAL_FILE_NOT_TRASHED).len(),
        2,
        "{journal:?}"
    );
    assert!(
        journal
            .entries
            .iter()
            .all(|entry| !entry.text.contains("xylophonic")
                && entry
                    .fields
                    .iter()
                    .all(|(_, value)| !value.contains("xylophonic"))),
        "{journal:?}"
    );
}

#[test]
fn a_caller_that_cannot_be_told_is_refused_and_said() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    // Processes whose control groups cannot be read.
    places.processes = home.path().join("no processes");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let path = document(home.path(), "kept");
    let file = std::fs::File::open(&path).expect("opened");
    let call = call(TRASH, "TrashFile", vec![Value::UnixFd(0)]).with_fds(vec![file.into()]);
    assert_eq!(
        refusal(&mut client, &call),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert!(path.exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert!(
        said(&journal, &PORTAL_TRASH_CALLER_UNKNOWN)
            .iter()
            .any(|text| text.contains("where :1.")),
        "{journal:?}"
    );
}

#[test]
fn a_caller_in_an_app_s_unit_is_that_app_and_trashes_only_what_it_may_write() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    // The unit the image names an app's by, as the image writes it.
    let app = atomos_app_id::app_unit("org.x");
    places.processes = running_in(home.path(), &format!("app.slice/{app}"));
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    // Opened for reading alone: what the app's sandbox binds read-only.
    let kept = document(home.path(), "kept");
    let file = std::fs::File::open(&kept).expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(0));
    assert!(kept.exists());
    let path = document(home.path(), "written");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(1));
    assert!(!path.exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(&journal, &PORTAL_FILE_NOT_TRASHED),
        [
            "app org.x asked to trash a file, and it was not: it may not write the file it handed \
          over"
        ],
        "{journal:?}"
    );
    assert_eq!(
        said(&journal, &PORTAL_FILE_TRASHED),
        ["app org.x trashed a file"],
        "{journal:?}"
    );
}

#[test]
fn a_program_started_from_a_terminal_is_the_host() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    // The shell's own unit, which the Console's host service starts in the
    // apps' slice: what runs in it may do all the person may (Q-575).
    let shell = format!(
        "app.slice/{}{}.service",
        atomos_peer::unit::TERMINAL_PREFIX,
        "5e".repeat(16)
    );
    places.processes = running_in(home.path(), &shell);
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    // Opened for reading alone, which a confined app could not trash.
    let path = document(home.path(), "notes");
    let file = std::fs::File::open(&path).expect("opened");
    assert_eq!(trash_file(&mut client, file.into()), Value::Uint32(1));
    assert!(!path.exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(&journal, &PORTAL_FILE_TRASHED),
        ["the host trashed a file"],
        "{journal:?}"
    );
}

#[test]
fn a_caller_where_apps_run_as_no_app_is_refused_not_taken_for_the_host() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    // A scope systemd-run started in the apps' slice: no app's own unit.
    places.processes = running_in(home.path(), "app.slice/app-org.x.slice/run-u7.scope");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let path = document(home.path(), "kept");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("opened");
    let call = call(TRASH, "TrashFile", vec![Value::UnixFd(0)]).with_fds(vec![file.into()]);
    assert_eq!(
        refusal(&mut client, &call),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert!(path.exists());
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert!(
        said(&journal, &PORTAL_TRASH_CALLER_UNKNOWN).iter().any(|text| text.contains(
            " runs as no app where apps run: app.slice/app-org.x.slice/run-u7.scope is in the apps' slice"
        )),
        "{journal:?}"
    );
}

#[test]
fn a_sender_the_bus_no_longer_knows_is_not_told() {
    let mut bus = Bus::start("portal");
    let mut connection = bus.connect();
    let gone = Message::method_call(PATH, "TrashFile")
        .and_then(|call| call.with_sender(":1.4096"))
        .expect("a call");
    let uid = atomos_syscall::process::getuid().as_raw();
    let told = atomos_portal::caller::of(
        &mut connection,
        &gone,
        uid,
        std::path::Path::new("/proc"),
        PATIENCE,
    );
    assert!(
        matches!(told, Err(atomos_portal::caller::Error::Unanswered { ref sender, .. }) if sender == ":1.4096"),
        "{told:?}"
    );
    bus.stop();
}

#[test]
fn damaged_schemas_are_said_and_the_settings_portal_not_served() {
    let home = directory();
    let mut places = places(home.path());
    places.schemas = home.path().join("gschemas.compiled");
    std::fs::write(&places.schemas, "damaged").expect("written");
    let mut journal = Recording::default();
    let _portal = atomos_portal::service::Portal::new(places, &mut journal);
    let not_served = journal.of(&PORTAL_SETTINGS_NOT_SERVED);
    assert_eq!(not_served.len(), 1, "{journal:?}");
    assert_eq!(not_served[0].priority, atomos_journal::Priority::Error);
    assert!(
        not_served[0]
            .text
            .contains("the compiled schemas are damaged"),
        "{journal:?}"
    );
}

/// The schemas of the fixtures.
const FIXTURE_SCHEMAS: [&str; 4] = [
    "org.gnome.desktop.a11y.interface",
    "org.gnome.desktop.background",
    "org.gnome.desktop.interface",
    "org.gnome.desktop.wm.preferences",
];

/// The desktop the session says it is.
const DESKTOP: &str = "atomos";

/// `value` as `GVariant`'s text writes it (`g_variant_print` without its
/// types), for the types the test schemas have.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => format!("'{text}'"),
        Value::Boolean(flag) => flag.to_string(),
        Value::Int32(number) => number.to_string(),
        Value::Double(number) => format!("{number:?}"),
        Value::Array(array) if array.items().is_empty() => format!("@{} []", value.type_of()),
        Value::Array(array) => {
            let items: Vec<String> = array.items().iter().map(text).collect();
            format!("[{}]", items.join(", "))
        }
        other => panic!("a value of a type the test schemas do not have: {other:?}"),
    }
}

/// The oracle of the settings: every key of the test schemas, as the
/// portal reads it from the person's dconf database, written as
/// `GVariant`'s text and compared with what GSettings itself says
/// (`gsettings get`, GLib's dconf back end) over the same database, schemas
/// and desktop. dconf's profile is named by its path (`DCONF_PROFILE`),
/// which GLib and the portal read alike; it names the person's database
/// alone, as a site's lives under `/etc`, where a test writes nothing.
/// `gsettings` and GLib's dconf back end are Debian's, as an image installs
/// them, pinned and laid over the machine's own (decision 0077).
#[test]
#[ignore = "an oracle: needs the pinned gsettings and its dconf back end, and unshare, and the mechanism stage runs it"]
fn every_key_reads_as_gsettings_reads_it() {
    let home = directory();
    let config = home.path().join("config");
    std::fs::create_dir_all(config.join("dconf")).expect("made");
    std::fs::copy(fixture("user.db"), config.join("dconf/user")).expect("copied");
    let profile = home.path().join("profile");
    std::fs::write(&profile, "user-db:user\n").expect("written");
    let uid = atomos_syscall::process::getuid().as_raw();
    let places = dconf::Places {
        uid,
        named: Some(profile.display().to_string()),
        mandatory: home.path().join("run/dconf/user"),
        system: home.path().join("etc/dconf"),
        data: Vec::new(),
        runtime: None,
        config: config.clone(),
    };
    let (databases, unread) = Databases::read(&places.profile().expect("a profile"), &places);
    let told: Vec<String> = unread
        .iter()
        .map(|error| atomos_error::said(error))
        .collect();
    assert!(told.is_empty(), "{told:?}");
    let compiled = std::fs::read(fixture("schemas/gschemas.compiled")).expect("read");
    let read = schemas::read(&compiled, &FIXTURE_SCHEMAS).expect("the schemas");
    assert_eq!(read.len(), FIXTURE_SCHEMAS.len());
    let mut ours = BTreeMap::new();
    for schema in &read {
        for (key, value) in schemas::values(schema, &databases, &[DESKTOP]) {
            ours.insert((schema.id.clone(), key), text(&value));
        }
    }
    let mut theirs = BTreeMap::new();
    let gsettings = atomos_testkit::oracle::words("gsettings");
    for (schema, key) in ours.keys() {
        let out = Run::new(&gsettings[0])
            .args(&gsettings[1..])
            .args(["get", schema.as_str(), key.as_str()])
            .env("GSETTINGS_SCHEMA_DIR", fixture("schemas"))
            .env("GSETTINGS_BACKEND", "dconf")
            .env("DCONF_PROFILE", &profile)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_CURRENT_DESKTOP", DESKTOP)
            .env("HOME", home.path())
            // The session bus where the testkit names none: dconf reads
            // the database's file, and a bus it would watch it by refuses
            // at once.
            .output()
            .expect("gsettings runs");
        assert!(out.status.success(), "{schema} {key}: {out:?}");
        let said = String::from_utf8(out.stdout).expect("text");
        theirs.insert((schema.clone(), key.clone()), said.trim_end().to_owned());
    }
    assert_eq!(ours, theirs);
    // The control: the database is read, not only the schemas' defaults.
    let scheme = (
        "org.gnome.desktop.interface".to_owned(),
        "color-scheme".to_owned(),
    );
    assert_eq!(theirs[&scheme], "'prefer-dark'");
}
