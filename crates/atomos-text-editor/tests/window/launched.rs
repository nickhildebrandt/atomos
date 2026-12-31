// SPDX-License-Identifier: GPL-3.0-or-later

//! The program run as its own process beside the shell's tests: the
//! processes the tests launch, stopped should a test fail, what they write
//! on their standard error, and the bus they are found and asked on (split
//! from `shell`, CONTRIBUTING.md §5d rule 10).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use adw::prelude::*;
use atomos_activation::{Activation, Request};
use atomos_desktop_testkit::activation;
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::settings::SCHEMA;

use super::announcement::Announcements;
use super::{said, until, until_within};

/// An answer's bound in the milliseconds D-Bus counts in.
fn answer_milliseconds() -> i32 {
    i32::try_from(Timeout::Answer.duration().as_millis()).unwrap_or(i32::MAX)
}

/// The test's own connection to the bus.
pub(super) fn bus() -> gio::DBusConnection {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Calls the bus daemon's `method`.
pub(super) fn daemon(method: &str, parameters: &glib::Variant) -> Option<glib::Variant> {
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            Some(parameters),
            None,
            gio::DBusCallFlags::NONE,
            answer_milliseconds(),
            gio::Cancellable::NONE,
        )
        .ok()
}

/// Whether the bus's connection `name` is the process `pid`'s.
pub(super) fn of_process(name: &str, pid: u32) -> bool {
    daemon("GetConnectionUnixProcessID", &(name,).to_variant())
        .and_then(|answer| answer.get::<(u32,)>())
        .is_some_and(|(owner,)| owner == pid)
}

/// The unique name of the process `child`, once it has announced itself --
/// the first announcer `is_it` says is it -- and shows its first window. It
/// is never called before: a call that comes while its connection is still
/// starting is one GLib drops, with a critical message (`announcement`).
/// This is the one way the tests here find a process by its unique name.
pub(super) fn announced_window(
    child: &Launched,
    announcements: &Announcements,
    is_it: impl Fn(&str) -> bool,
) -> String {
    let name = RefCell::new(None);
    until_within("the process's announcement", Timeout::Start, || {
        child.running();
        name.replace(announcements.of(&is_it));
        name.borrow().is_some()
    });
    let name = name
        .into_inner()
        .unwrap_or_else(|| panic!("the process did not announce itself"));
    until_within("the process's window", Timeout::Start, || {
        child.running();
        shows_a_window(&name)
    });
    name
}

/// Calls `org.gtk.Actions` `method` of the program at `name` on `path`.
fn actions(name: &str, path: &str, method: &str, parameters: &glib::Variant) -> bool {
    bus()
        .call_sync(
            Some(name),
            path,
            "org.gtk.Actions",
            method,
            Some(parameters),
            None,
            gio::DBusCallFlags::NONE,
            answer_milliseconds(),
            gio::Cancellable::NONE,
        )
        .is_ok()
}

/// Activates the program's application action `action` over the bus.
pub(super) fn activate_remotely(name: &str, action: &str) {
    let parameters = glib::Variant::tuple_from_iter([
        action.to_variant(),
        Vec::<glib::Variant>::new().to_variant(),
        BTreeMap::<String, glib::Variant>::new().to_variant(),
    ]);
    assert!(
        actions(name, "/de/ts13/atomos/TextEditor", "Activate", &parameters),
        "{action} could not be activated"
    );
}

/// Whether the program at `name` shows its first window: the window's
/// actions are on the bus.
fn shows_a_window(name: &str) -> bool {
    actions(
        name,
        "/de/ts13/atomos/TextEditor/window/1",
        "List",
        &().to_variant(),
    )
}

/// A process of the program the test started: stopped, should the test
/// fail before it ends.
pub(super) struct Launched {
    /// The process.
    pub(super) child: RefCell<Child>,
    /// Where its standard error is written.
    errors: PathBuf,
}

impl Launched {
    /// Starts `command`, whose standard error goes to `errors`.
    pub(super) fn start(command: &mut Command, errors: &Path) -> Self {
        Self {
            child: RefCell::new(
                command
                    .spawn()
                    .unwrap_or_else(|error| panic!("{}", said(&error))),
            ),
            errors: errors.to_owned(),
        }
    }

    /// The process's identifier.
    pub(super) fn id(&self) -> u32 {
        self.child.borrow().id()
    }

    /// How it ended, once it has.
    fn exit(&self) -> Option<std::process::ExitStatus> {
        self.child
            .borrow_mut()
            .try_wait()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    }

    /// Holds that it still runs.
    pub(super) fn running(&self) {
        assert!(
            self.exit().is_none(),
            "the program ended: {}",
            read(&self.errors)
        );
    }

    /// Waits for it to end, within an answer's bound, and returns its exit
    /// code.
    pub(super) fn ended(&self, what: &str) -> Option<i32> {
        let finished = run::ended(&self.child.borrow(), Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert!(finished, "{what} did not end: {}", read(&self.errors));
        self.exit().and_then(|status| status.code())
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        let child = self.child.get_mut();
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The text of a file, or nothing where it cannot be read.
pub(super) fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Every line the process `name` wrote on its standard error, `errors`, is
/// either one of `told`, what it tells the person on its command line, or
/// an entry of its journal below warning: its journal writes each entry as
/// a line with its priority there (decision 0256), GLib's and GTK's
/// messages among them, which the program's writer hands to the same
/// journal -- so a warning, and any other line written past the journal,
/// fail.
pub(super) fn quiet(name: &str, errors: &str, told: &[String]) {
    let loud: Vec<&str> = errors
        .lines()
        .filter(|line| !matches!(line.get(..3), Some("<5>" | "<6>" | "<7>")))
        .filter(|line| !told.iter().any(|message| message == line))
        .collect();
    assert_eq!(loud, Vec::<&str>::new(), "the {name} process: {errors}");
}

/// A launcher -- Files, the dock -- asks the program on the bus, by the one
/// launcher, as D-Bus activation has it (decision 0239): it answers
/// `Activate` with a token at its path (what the handler presents is
/// `restoring::activation_presents`'s to hold); it opens `uri`, which
/// its session file `state` then names; and it runs the desktop entry's
/// action, a third window.
pub(super) fn launcher_asked(state: &Path, uri: &str) {
    activation::ask(SCHEMA.word(), Request::Activate, activation::by_act())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    activation::ask(
        SCHEMA.word(),
        Request::Open(&[uri.to_owned()]),
        activation::by_act(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the session naming the file a launcher handed", || {
        read(state).contains(uri)
    });
    activation::ask(
        SCHEMA.word(),
        Request::Action {
            name: "new-window",
            parameter: None,
        },
        Activation::Unprompted,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the desktop entry's new window", || {
        actions(
            SCHEMA.word(),
            "/de/ts13/atomos/TextEditor/window/3",
            "List",
            &().to_variant(),
        )
    });
}
