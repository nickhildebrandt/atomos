// SPDX-License-Identifier: Apache-2.0

//! An app of the kit reached by D-Bus activation on the display's private
//! session bus (decisions 0238 and 0239): the launcher
//! (`atomos_activation`) asks it to show itself, to open files and to run
//! an action, each with the activation token, and GIO serves the interface
//! for it under its identifier; an app that opens no files refuses `Open`;
//! an app made a process apart, or one the bus knows nothing of, is reached
//! by no launcher.

#[path = "common/line.rs"]
mod line;

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_activation::{self as activation, Request};
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::until_undrained;

/// The program the tests make an app of: one that opens files.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Activation"),
    name: "Activation Test",
    summary: "Tests the activation",
    about: Label::new("_About Activation Test"),
    domain: "atomos-kit-activation-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "Upstream",
            point: Point::Release("1.0"),
            licence: Licence::Gpl2OrLater,
        },
        copyright: "Copyright The Upstream Authors",
        authors: &["An Author"],
    },
    sources: &[],
    manual: "desktop/activation-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// A program of an app that opens no files.
static CLOSED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Activation", "Closed"),
    ..PROGRAM
};

/// A program run apart.
static APART: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Activation", "Apart"),
    ..PROGRAM
};

/// A program whose app serves objects of its own on the bus.
static SERVING: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Activation", "Serving"),
    ..PROGRAM
};

/// A program registered before it would be made apart.
/// An application the kit did not make, on the bus.
const PLAIN: &str = "de.ts13.atomos.KitTest.Plain";

static REGISTERED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Activation", "Registered"),
    ..PROGRAM
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "a_launcher_shows_the_app_opens_files_and_runs_an_action",
            asked,
        ),
        Test::new("an_app_that_opens_no_files_refuses_open", open_refused),
        Test::new(
            "an_app_apart_or_unknown_to_the_bus_is_reached_by_no_launcher",
            unreached,
        ),
        Test::new(
            "what_an_app_serves_is_served_before_its_name_is_taken",
            served_before_the_name,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A call the test app was asked: its signal's name, and its files' URIs
/// or its action's parameter.
type Call = (String, Vec<String>);

/// What the test app was asked: each call, in order.
#[derive(Debug, Clone, Default)]
struct Asked(Rc<RefCell<Vec<Call>>>);

impl Asked {
    /// Records `what`, with `items`.
    fn record(&self, what: &str, items: Vec<String>) {
        self.0.borrow_mut().push((what.to_owned(), items));
    }

    /// What was asked so far.
    fn all(&self) -> Vec<Call> {
        self.0.borrow().clone()
    }
}

/// The app of `program`, with `flags`, registered, recording what it is
/// asked; its action `zoom` takes an `i`.
fn app(program: &'static Program, flags: gio::ApplicationFlags) -> (adw::Application, Asked) {
    let application = program::application(program, flags);
    let asked = Asked::default();
    application.connect_activate({
        let asked = asked.clone();
        move |_| asked.record("activate", Vec::new())
    });
    if flags.contains(gio::ApplicationFlags::HANDLES_OPEN) {
        application.connect_open({
            let asked = asked.clone();
            move |_, files, _| {
                asked.record("open", files.iter().map(|file| file.uri().into()).collect());
            }
        });
    }
    let zoom = gio::SimpleAction::new("zoom", Some(glib::VariantTy::INT32));
    zoom.connect_activate({
        let asked = asked.clone();
        move |_, parameter| {
            let shown = parameter.map(|value| value.print(false).to_string());
            asked.record("zoom", shown.into_iter().collect());
        }
    });
    application.add_action(&zoom);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    (application, asked)
}

fn asked() {
    let (application, asked) = app(&PROGRAM, gio::ApplicationFlags::HANDLES_OPEN);
    // GIO exports it at the path its identifier makes.
    assert_eq!(
        application.dbus_object_path().as_deref(),
        Some(activation::object_path(PROGRAM.identifier.word()).as_str())
    );
    let identifier = PROGRAM.identifier;
    let ask = |request, token| {
        glib::MainContext::default().block_on(activation::ask(identifier.word(), request, token))
    };
    ask(Request::Activate, Some("token-1"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let uris = [
        "file:///home/ada/notes.txt".to_owned(),
        "file:///home/ada/song.mp3".to_owned(),
    ];
    ask(Request::Open(&uris), Some("token-2"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let three = 3_i32.to_variant();
    ask(
        Request::Action {
            name: "zoom",
            parameter: Some(&three),
        },
        None,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the app is asked three times", || asked.all().len() == 3);
    assert_eq!(
        asked.all(),
        [
            ("activate".to_owned(), Vec::new()),
            ("open".to_owned(), uris.to_vec()),
            ("zoom".to_owned(), vec!["3".to_owned()]),
        ]
    );
}

fn open_refused() {
    let (_application, asked) = app(&CLOSED, gio::ApplicationFlags::empty());
    let uris = ["file:///home/ada/notes.txt".to_owned()];
    let refusal = glib::MainContext::default()
        .block_on(activation::ask(
            CLOSED.identifier.word(),
            Request::Open(&uris),
            None,
        ))
        .expect_err("an app that opens no files");
    assert!(refusal.matches(gio::DBusError::NotSupported), "{refusal:?}");
    assert!(asked.all().is_empty(), "{:?}", asked.all());
}

fn unreached() {
    let application = program::application(&APART, gio::ApplicationFlags::empty());
    // As a launch whose command line asks work of its own makes it, in
    // `handle-local-options`, before it registers.
    program::separate(&application);
    assert!(
        application
            .flags()
            .contains(gio::ApplicationFlags::NON_UNIQUE)
    );
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    // One already registered stays as it registered, and is not asked to
    // change: GIO refuses a registered application's flags with a critical.
    let (registered, _) = app(&REGISTERED, gio::ApplicationFlags::empty());
    let _ = atomos_desktop_testkit::warnings::taken();
    program::separate(&registered);
    assert!(
        !registered
            .flags()
            .contains(gio::ApplicationFlags::NON_UNIQUE)
    );
    assert_eq!(
        atomos_desktop_testkit::warnings::taken(),
        Vec::<String>::new(),
        "separate asked a registered application to change"
    );
    for name in [
        APART.identifier,
        atomos_namespace::name!("KitTest", "Nowhere"),
    ] {
        let unknown = glib::MainContext::default()
            .block_on(activation::ask(name.word(), Request::Activate, None))
            .expect_err("a name nobody owns, which the bus cannot start");
        assert!(
            unknown.matches(gio::DBusError::ServiceUnknown),
            "{name}: {unknown:?}"
        );
    }
}

/// Verifies: R21.6. Technique: state transition (served before the
/// application registers, after it, and never where it does not).
/// Oracle: observation (the bus's own word whether the application's name
/// has an owner, asked as the objects are served; decision 0262: a
/// provider the bus starts for its first call).
fn served_before_the_name() {
    let application = program::application(&SERVING, gio::ApplicationFlags::empty());
    let seen: Rc<RefCell<Vec<(String, bool)>>> = Rc::default();
    let owned = |connection: &gio::DBusConnection| {
        connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&(SERVING.identifier.word(),).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .ok()
            .and_then(|answer| answer.get::<(bool,)>())
            .is_some_and(|(owned,)| owned)
    };
    program::on_registration(&application, {
        let seen = seen.clone();
        move |_, connection, path| seen.borrow_mut().push((path.to_owned(), owned(connection)))
    });
    assert!(
        seen.borrow().is_empty(),
        "served before the application registered"
    );
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    let path = activation::object_path(SERVING.identifier.word());
    assert_eq!(*seen.borrow(), [(path.clone(), false)]);
    // An application registered already serves at once, its name taken.
    program::on_registration(&application, {
        let seen = seen.clone();
        move |_, connection, path| seen.borrow_mut().push((path.to_owned(), owned(connection)))
    });
    assert_eq!(*seen.borrow(), [(path.clone(), false), (path, true)]);
    // One never registered serves nothing.
    let unregistered = program::application(&APART, gio::ApplicationFlags::NON_UNIQUE);
    program::on_registration(&unregistered, |_, _, _| {
        panic!("an application on no bus served")
    });
    // One the kit did not make serves nothing before it is on the bus, and
    // at once after.
    let plain = adw::Application::builder().application_id(PLAIN).build();
    program::on_registration(&plain, |_, _, _| panic!("an application on no bus served"));
    plain
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    let plain_served: Rc<RefCell<Vec<String>>> = Rc::default();
    program::on_registration(&plain, {
        let plain_served = plain_served.clone();
        move |_, _, path| plain_served.borrow_mut().push(path.to_owned())
    });
    assert_eq!(*plain_served.borrow(), [activation::object_path(PLAIN)]);
}
