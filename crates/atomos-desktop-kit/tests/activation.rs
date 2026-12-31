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
use atomos_activation::{self as activation, Activation, Request};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::presenting;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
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
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["An Author"],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/activation-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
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
        Test::new(
            "a_window_presented_for_an_act_takes_its_token_once_before_it_shows",
            presented_for_an_act,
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
    ask(Request::Activate, Activation::of_act(Some("token-1")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let uris = [
        "file:///home/ada/notes.txt".to_owned(),
        "file:///home/ada/song.mp3".to_owned(),
    ];
    ask(Request::Open(&uris), Activation::of_act(Some("token-2")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let three = 3_i32.to_variant();
    ask(
        Request::Action {
            name: "zoom",
            parameter: Some(&three),
        },
        Activation::Unprompted,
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
            Activation::Unprompted,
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
            .block_on(activation::ask(
                name.word(),
                Request::Activate,
                Activation::Unprompted,
            ))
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

/// The windows' maps, in order, by each window's name.
type Maps = Rc<RefCell<Vec<&'static str>>>;

/// A window whose maps are seen, and the tokens it takes as its startup ID
/// (`presenting::taken_by`).
fn window_watched(maps: &Maps, name: &'static str) -> (gtk::Window, presenting::Taken) {
    let window = gtk::Window::new();
    window.connect_map({
        let maps = maps.clone();
        move |_| maps.borrow_mut().push(name)
    });
    let taken = presenting::taken_by(&window);
    (window, taken)
}

/// A search provider's own action shows its window by the kit's
/// `presenting` (R22.88): the token handed is set as the first window's
/// startup ID as it is shown, used once, taken at once by a window shown
/// already, and never left for a window shown after the act -- neither one
/// no window took, nor where none was handed.
fn presented_for_an_act() {
    let maps: Maps = Rc::default();
    let ((first, first_took), (second, second_took), (third, third_took)) = (
        window_watched(&maps, "first"),
        window_watched(&maps, "second"),
        window_watched(&maps, "third"),
    );
    let returned = presenting::handing("the-person-s-act".to_owned(), || {
        presenting::present(&first);
        presenting::present(&second);
        "done"
    });
    assert_eq!(returned, "done");
    assert_eq!(maps.take(), ["first", "second"]);
    assert_eq!(first_took.take(), ["the-person-s-act"]);
    assert_eq!(second_took.take(), Vec::<String>::new());
    // A window shown already takes the next act's token at once.
    presenting::handing("the-next-act".to_owned(), || presenting::present(&first));
    assert_eq!(first_took.take(), ["the-next-act"]);
    // None handed, one no window took, and none after the act: none set.
    presenting::handing(String::new(), || presenting::present(&second));
    presenting::handing("taken-by-none".to_owned(), || ());
    presenting::present(&third);
    assert_eq!(maps.take(), ["third"]);
    for took in [&first_took, &second_took, &third_took] {
        assert_eq!(took.take(), Vec::<String>::new());
    }
    // An act within another hands its own token, and the outer one's stays
    // for the outer act's window.
    let (inner, inner_took) = window_watched(&maps, "inner");
    presenting::handing("the-outer-act".to_owned(), || {
        presenting::handing("the-inner-act".to_owned(), || presenting::present(&inner));
        presenting::present(&second);
    });
    assert_eq!(maps.take(), ["inner"]);
    assert_eq!(inner_took.take(), ["the-inner-act"]);
    assert_eq!(second_took.take(), ["the-outer-act"]);
    // A token is taken by the window presented, not by another watched one.
    assert_eq!(first_took.take(), Vec::<String>::new());
    for window in [first, second, third, inner] {
        window.destroy();
    }
}
