// SPDX-License-Identifier: Apache-2.0

//! The bus name and object path a desktop file ID makes, the platform data a
//! launcher sends and the shape of each request, against the Desktop Entry
//! Specification and the D-Bus Specification's name rules.

use std::path::Path;

use atomos_activation::{
    ACTIVATABLE, ACTIVATE, ACTIVATE_ACTION, ACTIVATION_TOKEN, Activation, INTERFACE, LONGEST_NAME,
    OPEN, Request, STARTUP_ID, Token, activatable, ask, bus_name, for_content_type, object_path,
};
use atomos_testkit::timeout::Timeout;
use gio::prelude::AppInfoExt;
use glib::VariantDict;
use glib::prelude::*;
use proptest::prelude::*;

/// The group of a desktop entry's keys.
const GROUP: &str = "Desktop Entry";

/// A desktop entry of an application running `true`, with [`ACTIVATABLE`] set
/// to `dbus_activatable` or left out for `None`; read from a key file alone,
/// it has no desktop file ID.
fn entry(dbus_activatable: Option<bool>) -> gio::AppInfo {
    let keys = glib::KeyFile::new();
    keys.set_string(GROUP, "Type", "Application");
    keys.set_string(GROUP, "Name", "Example");
    keys.set_string(GROUP, "Exec", "true");
    if let Some(value) = dbus_activatable {
        keys.set_boolean(GROUP, ACTIVATABLE, value);
    }
    gio_unix::DesktopAppInfo::from_keyfile(&keys)
        .unwrap_or_else(|| panic!("GIO refused the entry {:?}", keys.to_data()))
        .upcast()
}

/// What the desktop entry `app` says under [`ACTIVATABLE`]; `None` when `app`
/// is no desktop entry.
fn says_activatable(app: &gio::AppInfo) -> Option<bool> {
    app.downcast_ref::<gio_unix::DesktopAppInfo>()
        .map(|entry| entry.boolean(ACTIVATABLE))
}

/// One valid element of a well-known name: no leading digit, only
/// `[A-Za-z0-9_-]`.
const ELEMENT: &str = "[A-Za-z_-][A-Za-z0-9_-]{0,15}";

/// A valid well-known name of two to six elements.
fn valid_name() -> impl Strategy<Value = String> {
    prop::collection::vec(ELEMENT, 2..=6).prop_map(|elements| elements.join("."))
}

/// The value `platform` holds under `key`, as a string.
fn string_under(platform: &glib::Variant, key: &str) -> Option<String> {
    VariantDict::new(Some(platform))
        .lookup_value(key, None)
        .and_then(|value| value.get::<String>())
}

/// The same name with each element's first character turned into the digit
/// `digit`.
fn digit_led(name: &str, element_index: usize, digit: char) -> String {
    name.split('.')
        .enumerate()
        .map(|(index, element)| {
            if index == element_index {
                format!("{digit}{}", &element[1..])
            } else {
                element.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[test]
fn the_interface_and_methods_are_the_specified_ones() {
    assert_eq!(INTERFACE, "org.freedesktop.Application");
    assert_eq!(ACTIVATE, "Activate");
    assert_eq!(OPEN, "Open");
    assert_eq!(ACTIVATE_ACTION, "ActivateAction");
    assert_eq!(ACTIVATABLE, "DBusActivatable");
    assert_eq!(ACTIVATION_TOKEN, "activation-token");
    assert_eq!(STARTUP_ID, "desktop-startup-id");
}

#[test]
fn the_specification_example_makes_its_name_and_path() {
    assert_eq!(
        bus_name("org.example.FooViewer.desktop"),
        Some("org.example.FooViewer")
    );
    assert_eq!(
        object_path("org.example.FooViewer"),
        "/org/example/FooViewer"
    );
    assert_eq!(
        bus_name("org._7_zip.Archiver.desktop"),
        Some("org._7_zip.Archiver")
    );
    assert_eq!(object_path("org.foo-bar.Viewer"), "/org/foo_bar/Viewer");
}

#[test]
fn a_name_of_the_longest_length_is_accepted() {
    let name = format!("org.{}", "a".repeat(LONGEST_NAME - "org.".len()));
    assert_eq!(name.len(), LONGEST_NAME);
    assert_eq!(bus_name(&format!("{name}.desktop")), Some(name.as_str()));
}

#[test]
fn an_id_without_the_desktop_suffix_is_refused() {
    assert_eq!(bus_name("org.example.FooViewer"), None);
    assert_eq!(bus_name("org.example.FooViewer.Desktop"), None);
    assert_eq!(bus_name(".desktop"), None);
    assert_eq!(bus_name(""), None);
}

#[test]
fn the_activate_request_carries_only_platform_data() {
    let (method, parameters) = Request::Activate.call(Activation::Unprompted.platform_data());
    assert_eq!(method, ACTIVATE);
    assert_eq!(parameters.type_().as_str(), "(a{sv})");
    assert_eq!(parameters.print(false).as_str(), "({},)");
}

#[test]
fn the_open_request_carries_uris_then_platform_data() {
    let uris = ["a".to_owned(), "b".to_owned()];
    let (method, parameters) = Request::Open(&uris).call(Activation::Unprompted.platform_data());
    assert_eq!(method, OPEN);
    assert_eq!(parameters.type_().as_str(), "(asa{sv})");
    assert_eq!(parameters.print(false).as_str(), "(['a', 'b'], {})");
}

#[test]
fn the_action_request_boxes_its_parameter() {
    let parameter = 7i32.to_variant();
    let request = Request::Action {
        name: "zoom",
        parameter: Some(&parameter),
    };
    let (method, parameters) = request.call(Activation::Unprompted.platform_data());
    assert_eq!(method, ACTIVATE_ACTION);
    assert_eq!(parameters.type_().as_str(), "(sava{sv})");
    assert_eq!(parameters.print(false).as_str(), "('zoom', [<7>], {})");
}

#[test]
fn an_action_without_parameter_sends_an_empty_array() {
    let request = Request::Action {
        name: "quit",
        parameter: None,
    };
    let (method, parameters) = request.call(Activation::Unprompted.platform_data());
    assert_eq!(method, ACTIVATE_ACTION);
    assert_eq!(parameters.type_().as_str(), "(sava{sv})");
    assert_eq!(parameters.child_value(1).n_children(), 0);
    assert_eq!(parameters.print(false).as_str(), "('quit', [], {})");
}

#[test]
fn strings_holding_a_nul_are_sent_empty() {
    let uris = ["file:///a\0b".to_owned(), "c".to_owned()];
    let (_method, parameters) = Request::Open(&uris).call(Activation::Unprompted.platform_data());
    assert_eq!(parameters.print(false).as_str(), "(['', 'c'], {})");
    let request = Request::Action {
        name: "zoom\0in",
        parameter: None,
    };
    let (_method, parameters) = request.call(Activation::Unprompted.platform_data());
    assert_eq!(parameters.print(false).as_str(), "('', [], {})");
}

/// Requirement: a request says why it is made, and only a person's act
/// with its token hands a token on (the rulebook's R22.88); an empty token
/// is how a launcher says it has none, and one holding a NUL is no D-Bus
/// string. Technique: partition (each variant; a token empty, holding a
/// NUL, and whole). Oracle: specification (the Desktop Entry
/// Specification's platform data).
#[test]
fn only_an_act_with_its_token_hands_a_token_on() {
    for (activation, written) in [
        (Activation::Unprompted, 0),
        (Activation::Tokenless, 0),
        (Activation::of_act(None), 0),
        (Activation::of_act(Some("")), 0),
        (Activation::of_act(Some("\0")), 0),
        (Activation::of_act(Some("token\0tail")), 0),
        (Activation::of_act(Some("a1")), 2),
    ] {
        let platform = activation.platform_data();
        assert_eq!(platform.type_().as_str(), "a{sv}");
        assert_eq!(platform.n_children(), written);
    }
    assert_eq!(Activation::of_act(Some("\0")), Activation::Tokenless);
    assert_eq!(Token::given(""), None);
    assert_eq!(
        Activation::of_act(Some("a1")),
        Activation::Token(Token::given("a1").unwrap_or_else(|| panic!("a token")))
    );
    assert_eq!(Activation::of_act(Some("a1")).handed(), "a1");
    for none in [Activation::Tokenless, Activation::Unprompted] {
        assert_eq!(none.handed(), "");
    }
}

/// Requirement: a token is never printed (the rulebook's R22.88; CONTRIBUTING
/// §6: secrets are never logged): a bearer's right to the focus, which no
/// other client may learn. Technique: example. Oracle: specification.
#[test]
fn a_token_is_never_printed() {
    let token = "the-person-s-act";
    let activation = Activation::of_act(Some(token));
    let printed = format!("{activation:?}");
    assert_eq!(printed, "Token(Token(..))");
    assert!(!printed.contains(token));
}

#[test]
fn asking_with_a_nul_in_a_uri_or_an_action_is_refused_before_any_bus() {
    let uris = ["file:///a\0b".to_owned(), "c".to_owned()];
    for request in [
        Request::Open(&uris),
        Request::Action {
            name: "zoom\0in",
            parameter: None,
        },
    ] {
        let outcome = glib::MainContext::new().block_on(ask(
            "org.example.App",
            request,
            Activation::Unprompted,
        ));
        let error = outcome
            .err()
            .unwrap_or_else(|| panic!("{request:?} was asked"));
        let said = atomos_error::said(&error);
        assert!(error.matches(gio::IOErrorEnum::InvalidArgument), "{said}");
        assert!(error.message().contains("NUL"), "{said}");
    }
}

#[test]
fn asking_with_an_invalid_name_is_refused_before_any_bus() {
    let outcome = glib::MainContext::new().block_on(ask(
        "not a name",
        Request::Activate,
        Activation::Unprompted,
    ));
    let error = outcome
        .err()
        .unwrap_or_else(|| panic!("an invalid name was asked"));
    assert!(
        error.matches(gio::IOErrorEnum::InvalidArgument),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_entry_not_saying_activatable_has_no_bus_name() {
    for dbus_activatable in [Some(false), None] {
        let app = entry(dbus_activatable);
        assert_eq!(says_activatable(&app), Some(false), "{dbus_activatable:?}");
        assert_eq!(activatable(&app), None, "{dbus_activatable:?}");
    }
}

#[test]
fn an_activatable_entry_without_an_id_has_no_bus_name() {
    let app = entry(Some(true));
    assert_eq!(says_activatable(&app), Some(true));
    assert_eq!(app.id(), None);
    assert_eq!(activatable(&app), None);
}

/// The test that reads installed entries, by its name: run again in a
/// process of its own whose `XDG_DATA_HOME` holds them, as GIO finds an
/// entry by its desktop file ID there.
const INSTALLED: &str = "an_installed_activatable_entry_has_the_bus_name_its_id_makes";

#[test]
fn an_installed_activatable_entry_has_the_bus_name_its_id_makes() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"));
    if std::env::var_os("XDG_DATA_HOME").is_some_and(|data| Path::new(&data).starts_with(scratch)) {
        // Run again: GIO reads the entries of XDG_DATA_HOME.
        let installed = |id: &str| {
            gio_unix::DesktopAppInfo::new(id)
                .unwrap_or_else(|| panic!("GIO finds no entry {id}"))
                .upcast::<gio::AppInfo>()
        };
        assert_eq!(
            activatable(&installed("org.example.Activatable.desktop")).as_deref(),
            Some("org.example.Activatable")
        );
        // One element is no well-known name.
        assert_eq!(activatable(&installed("example.desktop")), None);
        return;
    }
    let entry =
        format!("[{GROUP}]\nType=Application\nName=Example\nExec=true\n{ACTIVATABLE}=true\n");
    run_with_installed(
        INSTALLED,
        &[
            ("org.example.Activatable.desktop", entry.as_str()),
            ("example.desktop", entry.as_str()),
        ],
    );
}

/// Runs the test named `test` again in a process of its own, whose
/// `XDG_DATA_HOME` holds `files` -- each a path under it and its text --,
/// and asserts that the run ends within its bound and passes.
fn run_with_installed(test: &str, files: &[(&str, &str)]) {
    let data = tempfile::Builder::new()
        .prefix("activation-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let applications = data.path().join("applications");
    std::fs::create_dir(&applications)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, text) in files {
        std::fs::write(applications.join(name), text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let mut child = atomos_testkit::run::test_started(test, "XDG_DATA_HOME", data.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "the run with the entries did not end"
    );
    let status = child
        .wait()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        status.success(),
        "the run with the entries failed: {status:?}"
    );
}

/// The test that reads a content type's applications, by its name: run
/// again with installed entries, their `mimeinfo.cache` and a
/// `mimeapps.list` naming each type's default, as GIO resolves a type's
/// applications.
const BY_TYPE: &str = "a_type_s_app_is_its_default_where_activatable_else_the_first_that_is";

#[test]
fn a_type_s_app_is_its_default_where_activatable_else_the_first_that_is() {
    // Equivalence classes of a type's applications, each named default by
    // `mimeapps.list`: an activatable default; a default that is not
    // activatable, with an activatable other; none activatable.
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"));
    if std::env::var_os("XDG_DATA_HOME").is_some_and(|data| Path::new(&data).starts_with(scratch)) {
        let named = |content_type: &str| for_content_type(content_type).map(|(_, name)| name);
        assert_eq!(
            named("text/x-atomos-direct").as_deref(),
            Some("org.example.Activatable")
        );
        assert_eq!(
            named("text/x-atomos-past-default").as_deref(),
            Some("org.example.Activatable")
        );
        let (app, _) = for_content_type("text/x-atomos-past-default")
            .unwrap_or_else(|| panic!("no app opens the type past its default"));
        assert_eq!(app.id().as_deref(), Some("org.example.Activatable.desktop"));
        assert_eq!(named("text/x-atomos-plain"), None);
        return;
    }
    let activatable = format!(
        "[{GROUP}]\nType=Application\nName=Activatable\nExec=true\n{ACTIVATABLE}=true\n\
         MimeType=text/x-atomos-direct;text/x-atomos-past-default;\n"
    );
    let plain = format!(
        "[{GROUP}]\nType=Application\nName=Plain\nExec=true\n\
         MimeType=text/x-atomos-past-default;text/x-atomos-plain;\n"
    );
    let defaults = "[Default Applications]\n\
         text/x-atomos-direct=org.example.Activatable.desktop\n\
         text/x-atomos-past-default=org.example.Plain.desktop\n\
         text/x-atomos-plain=org.example.Plain.desktop\n";
    // GIO registers a type's applications from the cache that
    // `update-desktop-database` writes, as the image's engine writes it
    // (decision 0239), not from the entries' `MimeType` keys.
    let registered = "[MIME Cache]\n\
         text/x-atomos-direct=org.example.Activatable.desktop;\n\
         text/x-atomos-past-default=org.example.Plain.desktop;org.example.Activatable.desktop;\n\
         text/x-atomos-plain=org.example.Plain.desktop;\n";
    run_with_installed(
        BY_TYPE,
        &[
            ("org.example.Activatable.desktop", activatable.as_str()),
            ("org.example.Plain.desktop", plain.as_str()),
            ("mimeapps.list", defaults),
            ("mimeinfo.cache", registered),
        ],
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn valid_names_round_trip_through_bus_name(name in valid_name()) {
        prop_assert!(gio::dbus_is_name(&name));
        let id = format!("{name}.desktop");
        prop_assert_eq!(bus_name(&id), Some(name.as_str()));
    }

    #[test]
    fn ids_without_the_suffix_are_refused(name in valid_name()) {
        prop_assert!(bus_name(&name).is_none(), "{}", name);
    }

    #[test]
    fn digit_led_elements_are_refused(
        name in valid_name(),
        element_index in 0usize..6,
        digit in prop::char::range('0', '9'),
    ) {
        let element_index = element_index % name.split('.').count();
        let id = format!("{}.desktop", digit_led(&name, element_index, digit));
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn single_element_names_are_refused(element in ELEMENT) {
        let id = format!("{element}.desktop");
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn empty_elements_are_refused(name in valid_name(), position in 0usize..3) {
        let id = match position {
            0 => format!(".{name}.desktop"),
            1 => format!("{name}..desktop"),
            _ => format!("{}.desktop", name.replacen('.', "..", 1)),
        };
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn names_longer_than_the_longest_are_refused(extra in 1usize..64) {
        let name = format!("org.{}", "a".repeat(LONGEST_NAME - "org.".len() + extra));
        prop_assert!(name.len() > LONGEST_NAME);
        let id = format!("{name}.desktop");
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn names_with_a_foreign_character_are_refused(
        name in valid_name(),
        foreign in "[^A-Za-z0-9_.-]",
        offset in 0usize..128,
    ) {
        let boundaries: Vec<usize> = (0..=name.len()).collect();
        let at = boundaries[offset % boundaries.len()];
        let id = format!("{}{foreign}{}.desktop", &name[..at], &name[at..]);
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn colon_led_names_are_refused(name in valid_name()) {
        let id = format!(":{name}.desktop");
        prop_assert!(bus_name(&id).is_none(), "{}", id);
    }

    #[test]
    fn object_paths_are_valid_and_free_of_dots_and_dashes(name in valid_name()) {
        let path = object_path(&name);
        prop_assert!(path.starts_with('/'));
        prop_assert!(!path.contains('.') && !path.contains('-'));
        prop_assert_eq!(path.len(), name.len() + 1);
        prop_assert!(glib::Variant::is_object_path(&path), "{}", path);
    }

    #[test]
    fn platform_data_holds_a_token_under_both_keys(token in ".{0,64}") {
        let platform = Activation::of_act(Some(&token)).platform_data();
        prop_assert_eq!(platform.type_().as_str(), "a{sv}");
        if token.is_empty() || token.contains('\0') {
            prop_assert_eq!(platform.n_children(), 0);
        } else {
            prop_assert_eq!(platform.n_children(), 2);
            prop_assert_eq!(string_under(&platform, ACTIVATION_TOKEN), Some(token.clone()));
            prop_assert_eq!(string_under(&platform, STARTUP_ID), Some(token));
        }
    }

    #[test]
    fn each_request_keeps_its_type_with_any_token(
        token in "[A-Za-z0-9_-]{1,32}",
        uris in prop::collection::vec("[a-z]{1,8}:[a-z/]{0,16}", 0..4),
        action in "[a-z]{1,12}",
        parameter in proptest::option::of(any::<i32>()),
    ) {
        let parameter = parameter.map(|value| value.to_variant());
        let requests = [
            (Request::Activate, "(a{sv})"),
            (Request::Open(&uris), "(asa{sv})"),
            (Request::Action { name: &action, parameter: parameter.as_ref() }, "(sava{sv})"),
        ];
        for (request, signature) in requests {
            let (_method, parameters) =
                request.call(Activation::of_act(Some(&token)).platform_data());
            prop_assert_eq!(parameters.type_().as_str(), signature);
            let last = parameters.child_value(parameters.n_children() - 1);
            prop_assert_eq!(string_under(&last, ACTIVATION_TOKEN), Some(token.clone()));
        }
    }
}
