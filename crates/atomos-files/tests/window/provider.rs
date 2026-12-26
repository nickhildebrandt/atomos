// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider as the shell asks it (decision 0262): over the
//! private bus, from a connection of the test's own, each method of
//! `org.gnome.Shell.SearchProvider2` at the application's path -- the
//! files beneath the home folder by name, the most relevant first, hidden
//! ones passed over; their names, folders and icons; a file opened in its
//! type's app, a folder in Files, and a search in a window of the home
//! folder.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_files::search_provider::{
    self, Activate, Call, INTERFACE, INTROSPECTION, Initial, Launch, Metas, OBJECT, Subsearch,
    path_of,
};
use atomos_files::settings::SCHEMA;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use gio::prelude::DBusMethodCall;

use super::operations::{VIEWER, apps};
use super::{AtHome, browser_of, drained, registered, said, until};

/// The tests of the search provider.
pub(crate) fn provider_tests() -> Vec<Test> {
    vec![
        Test::new("provider_finds_files_beneath_the_home_by_name", results),
        Test::new(
            "provider_describes_a_file_by_its_name_folder_and_icon",
            metas,
        ),
        Test::new(
            "provider_opens_a_file_a_folder_and_a_search",
            results_opened,
        ),
        Test::new("provider_reads_every_method_to_its_arguments", calls),
        Test::new("provider_is_served_once_at_the_application_s_path", served),
    ]
}

/// A connection of the test's own to the private bus.
fn shell() -> gio::DBusConnection {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The answer, or the error, of the provider served by `destination` to
/// `method` with `parameters`, asked from `shell` while the main context
/// runs the serving side.
fn called(
    shell: &gio::DBusConnection,
    destination: &str,
    method: &str,
    parameters: &glib::Variant,
) -> Result<glib::Variant, glib::Error> {
    let answer = Rc::new(RefCell::new(None));
    let kept = answer.clone();
    shell.call(
        Some(destination),
        OBJECT,
        INTERFACE,
        method,
        Some(parameters),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
        move |result| {
            kept.replace(Some(result));
        },
    );
    until(&format!("the answer to {method}"), || {
        answer.borrow().is_some()
    });
    answer.take().unwrap_or_else(|| panic!("no answer"))
}

/// Files's answer to `method` with `parameters`.
fn asked_of_files(
    shell: &gio::DBusConnection,
    method: &str,
    parameters: &glib::Variant,
) -> glib::Variant {
    called(shell, SCHEMA, method, parameters)
        .unwrap_or_else(|error| panic!("{method}: {}", said(&error)))
}

/// The strings of an answer of `(as)`.
fn strings(answer: &glib::Variant) -> Vec<String> {
    answer.get::<(Vec<String>,)>().map_or_else(
        || panic!("not (as): {}", answer.type_()),
        |(strings,)| strings,
    )
}

/// The URI of `path`, as the provider names a result.
fn uri(path: &Path) -> String {
    gio::File::for_path(path).uri().to_string()
}

/// The results: a file by a word of its name, at any depth; the shallower
/// first; a hidden file passed over; terms that make no query answer
/// nothing; a narrower search searched again; a home that cannot be read
/// answers D-Bus's `Failed`.
fn results() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    registered();
    let shell = shell();
    let initial = |terms: &[&str]| {
        strings(&asked_of_files(
            &shell,
            "GetInitialResultSet",
            &(terms.to_vec(),).to_variant(),
        ))
    };
    assert_eq!(
        initial(&["intro"]),
        [uri(&folder.join("docs/guide/intro.txt"))]
    );
    let texts = initial(&["txt"]);
    let notes = texts
        .iter()
        .position(|found| *found == uri(&folder.join("notes.txt")));
    let readme = texts
        .iter()
        .position(|found| *found == uri(&folder.join("docs/readme.txt")));
    assert!(
        notes.is_some() && readme.is_some() && notes < readme,
        "the shallower first: {texts:?}"
    );
    assert_eq!(initial(&["hidden"]), Vec::<String>::new());
    assert_eq!(initial(&[" "]), Vec::<String>::new());
    let narrower = strings(&asked_of_files(
        &shell,
        "GetSubsearchResultSet",
        &(texts, vec!["zebra"]).to_variant(),
    ));
    assert_eq!(narrower, [uri(&folder.join("Zebra.txt"))]);
    // A home that is not there.
    let own = self::shell();
    let registration = search_provider::register(
        &own,
        &registered(),
        Path::new("/nonexistent/home/of/nobody"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let name = own.unique_name().unwrap_or_else(|| panic!("no name"));
    let refused = called(
        &shell,
        &name,
        "GetInitialResultSet",
        &(vec!["notes"],).to_variant(),
    )
    .err()
    .unwrap_or_else(|| panic!("a home that is not there searched"));
    assert!(
        refused.message().contains("nonexistent"),
        "{}",
        refused.message()
    );
    let _ = own.unregister_object(registration);
    let _ = own.close_sync(gio::Cancellable::NONE);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// The metas: one for each result asked, in its order; a file's name, its
/// folder with the home written `~`, and its type's icon; a file gone
/// still named and placed; an identifier of no file of the home named by
/// itself. An identifier is read strictly: a URI spelt otherwise than GIO
/// spells it, the home itself and a file elsewhere name nothing.
fn metas() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let home = glib::home_dir();
    registered();
    let shell = shell();
    let identifiers = vec![
        uri(&folder.join("notes.txt")),
        uri(&folder.join("docs/guide")),
        uri(&home.join("gone.txt")),
        "file:///etc/hostname".to_owned(),
        "nothing".to_owned(),
    ];
    let answer = asked_of_files(
        &shell,
        "GetResultMetas",
        &(identifiers.clone(),).to_variant(),
    );
    let (metas,) = answer
        .get::<(Vec<HashMap<String, glib::Variant>>,)>()
        .unwrap_or_else(|| panic!("not (aa{{sv}}): {}", answer.type_()));
    let text = |meta: &HashMap<String, glib::Variant>, key: &str| {
        meta.get(key)
            .and_then(|value| value.str().map(str::to_owned))
    };
    assert_eq!(
        metas
            .iter()
            .map(|meta| text(meta, "id"))
            .collect::<Vec<_>>(),
        identifiers.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        metas
            .iter()
            .map(|meta| (text(meta, "name"), text(meta, "description")))
            .collect::<Vec<_>>(),
        [
            (Some("notes.txt".to_owned()), Some("~/project".to_owned())),
            (Some("guide".to_owned()), Some("~/project/docs".to_owned())),
            (Some("gone.txt".to_owned()), Some("~".to_owned())),
            (Some("file:///etc/hostname".to_owned()), None),
            (Some("nothing".to_owned()), None),
        ]
    );
    let icon = text(&metas[0], "gicon").unwrap_or_default();
    assert!(icon.contains("text"), "a text file's icon: {icon}");
    let icon = text(&metas[1], "gicon").unwrap_or_default();
    assert!(icon.contains("folder"), "a folder's icon: {icon}");
    assert!(
        text(&metas[2], "gicon").is_some(),
        "a file gone, by its name"
    );
    assert!(!metas[3].contains_key("gicon"));
    // Read strictly.
    let notes = folder.join("notes.txt");
    assert_eq!(path_of(&home, &uri(&notes)), Some(notes.clone()));
    let roundabout = uri(&folder.join("docs")).replace("/docs", "/docs/../notes.txt");
    assert_eq!(path_of(&home, &roundabout), None);
    assert_eq!(path_of(&home, &uri(&home)), None);
    assert_eq!(path_of(&home, "file:///etc/hostname"), None);
    assert_eq!(path_of(&home, "nothing"), None);
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// `ActivateResult` opens a file in its type's app by `Open`, a folder in
/// a window of Files; a file without an app, one whose app is not on the
/// bus, a file gone and an identifier of nothing open nothing.
/// `LaunchSearch` opens a window of the home folder searching for the
/// terms.
fn results_opened() {
    apps();
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let application = registered();
    let shell = shell();
    let activate = |identifier: &str| {
        let _ = asked_of_files(
            &shell,
            "ActivateResult",
            &(identifier, vec!["notes"], 0_u32).to_variant(),
        );
    };
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let notes = uri(&folder.join("notes.txt"));
    activate(&notes);
    until("the app is asked to open", || !viewer.opened().is_empty());
    assert_eq!(viewer.opened()[0].0, std::slice::from_ref(&notes));
    for nothing in [
        uri(&folder.join("data.bin")),
        uri(&folder.join("gone.txt")),
        "nothing".to_owned(),
    ] {
        activate(&nothing);
    }
    drained();
    assert_eq!(viewer.opened().len(), 1, "nothing else opened");
    drop(viewer);
    // The viewer gone from the bus: the file is not opened, and nothing
    // fails but the journal's line.
    activate(&notes);
    drained();
    // A folder opens in Files.
    let windows = |application: &adw::Application| {
        application
            .windows()
            .into_iter()
            .filter_map(|shown| shown.downcast::<Window>().ok())
            .collect::<Vec<_>>()
    };
    let docs = folder.join("docs");
    activate(&uri(&docs));
    until("a window at docs", || {
        windows(&application)
            .iter()
            .any(|window| browser_of(window).place() == Location::Folder(docs.clone()))
    });
    let _ = asked_of_files(
        &shell,
        "LaunchSearch",
        &(vec!["zebra", "txt"], 0_u32).to_variant(),
    );
    until("a window searching", || {
        windows(&application).iter().any(|window| {
            browser_of(window).place() == Location::Folder(glib::home_dir())
                && browser_of(window).query() == "zebra txt"
        })
    });
    for window in windows(&application) {
        window.destroy();
    }
    drained();
    let _ = shell.close_sync(gio::Cancellable::NONE);
}

/// Each method is read to its arguments; arguments of another type, and a
/// method the interface does not have, are errors of D-Bus's own; the
/// introspection declares each method the enumeration reads.
fn calls() {
    let parse = |method: &str, parameters: glib::Variant| {
        <Call as DBusMethodCall>::parse_call(OBJECT, Some(INTERFACE), method, parameters)
    };
    let terms = vec!["notes".to_owned()];
    assert_eq!(
        parse("GetInitialResultSet", (terms.clone(),).to_variant()).ok(),
        Some(Call::Initial(Initial {
            terms: terms.clone()
        }))
    );
    assert_eq!(
        parse(
            "GetSubsearchResultSet",
            (terms.clone(), terms.clone()).to_variant()
        )
        .ok(),
        Some(Call::Subsearch(Subsearch {
            previous: terms.clone(),
            terms: terms.clone()
        }))
    );
    assert_eq!(
        parse("GetResultMetas", (terms.clone(),).to_variant()).ok(),
        Some(Call::Metas(Metas {
            identifiers: terms.clone()
        }))
    );
    assert_eq!(
        parse("ActivateResult", ("x", terms.clone(), 7_u32).to_variant()).ok(),
        Some(Call::Activate(Activate {
            identifier: "x".to_owned(),
            terms: terms.clone(),
            timestamp: 7
        }))
    );
    assert_eq!(
        parse("LaunchSearch", (terms.clone(), 7_u32).to_variant()).ok(),
        Some(Call::Launch(Launch {
            terms,
            timestamp: 7
        }))
    );
    let wrong = parse("LaunchSearch", ("notes",).to_variant()).err();
    assert!(
        wrong.is_some_and(|error| error.matches(gio::DBusError::InvalidArgs)),
        "arguments of another type"
    );
    let unknown = parse("Search", ().to_variant()).err();
    assert!(
        unknown.is_some_and(|error| error.matches(gio::DBusError::UnknownMethod)),
        "a method of no interface"
    );
    let interface = search_provider::interface(INTROSPECTION)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let none = search_provider::interface("<node/>").err();
    assert!(
        none.is_some_and(|error| error.matches(gio::DBusError::UnknownInterface)),
        "an introspection without the interface"
    );
    for method in [
        "GetInitialResultSet",
        "GetSubsearchResultSet",
        "GetResultMetas",
        "ActivateResult",
        "LaunchSearch",
    ] {
        assert!(interface.lookup_method(method).is_some(), "{method}");
    }
}

/// The provider is served where the application's
/// `org.freedesktop.Application` is, as the Desktop Entry Specification
/// asks of an interface the entry declares by `Implements=`, and the entry
/// declares it; a second registration is refused, and said; an
/// application without a connection serves none.
fn served() {
    assert_eq!(OBJECT, atomos_activation::object_path(SCHEMA));
    let entry = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/data/de.ts13.atomos.Files.desktop.in"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        entry
            .lines()
            .any(|line| line == "Implements=org.gnome.Shell.SearchProvider2;"),
        "the entry declares the provider"
    );
    let application = registered();
    let connection = application
        .dbus_connection()
        .unwrap_or_else(|| panic!("no bus"));
    let home = glib::home_dir();
    assert!(
        search_provider::register(&connection, &application, &home).is_err(),
        "the object is served already"
    );
    assert!(
        search_provider::registered(Some(&connection), &application, &home).is_none(),
        "the object is served already"
    );
    assert!(
        search_provider::registered(None, &application, &home).is_none(),
        "no bus, no provider"
    );
}
