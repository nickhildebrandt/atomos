// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's application: an activation and a new window before the command
//! line is read, the one run of the command line with the folders given,
//! an item activated in a view, and translations refused.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_files::application;
use atomos_files::messages;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_testkit::timeout::Timeout;

use super::{AtHome, names, registered, settled, until};

/// The tests of this module, the one run of the command line after what
/// comes before it.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new(
            "application_before_the_command_line_opens_no_window",
            before_the_command_line,
        ),
        Test::new(
            "application_opens_the_folders_given_and_new_windows",
            folders_given,
        ),
        Test::new(
            "application_refused_translations_leave_the_messages",
            translations,
        ),
    ]
}

/// The windows of the application.
fn windows(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|shown| shown.downcast::<Window>().ok())
        .collect()
}

/// The places the application's windows show, in order.
fn places(application: &adw::Application) -> Vec<Location> {
    let mut shown: Vec<Location> = windows(application)
        .iter()
        .map(|window| window.browser().place())
        .collect();
    shown.sort_by_key(|place| format!("{place:?}"));
    shown
}

/// Before the command line is read, an activation, a new window and a
/// search open nothing: the settings are not open yet.
fn before_the_command_line() {
    let application = registered();
    application.activate();
    application.activate_action("new-window", None);
    application.activate_action("search", Some(&"notes".to_variant()));
    settled();
    assert_eq!(windows(&application), [] as [Window; 0]);
}

/// The one run of the application this process may make (`GApplication`
/// parses a command line once): each folder given opens in a window of its
/// own; an activation opens the home folder; a new window shows the place
/// of the window active; an item activated in a view opens it.
fn folders_given() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let docs = folder.join("docs");
    let home = glib::home_dir();
    let seen: Rc<RefCell<Vec<Vec<Location>>>> = Rc::default();
    let held = Rc::clone(&seen);
    let shown = docs.clone();
    let code = run(
        &[&folder.to_string_lossy(), &docs.to_string_lossy()],
        move |application| {
            until("both windows", || windows(application).len() == 2);
            held.borrow_mut().push(places(application));
            application.activate();
            until("a window at home", || windows(application).len() == 3);
            held.borrow_mut().push(places(application));
            let active = application
                .active_window()
                .and_downcast::<Window>()
                .map(|window| window.browser().place());
            application.activate_action("new-window", None);
            until("a new window", || windows(application).len() == 4);
            let again = places(application);
            assert!(
                active.as_ref().is_some_and(|place| again
                    .iter()
                    .filter(|shown| *shown == place)
                    .count()
                    == 2),
                "{active:?} in {again:?}"
            );
            // The folder `guide`, activated in the grid, opens.
            let window = windows(application)
                .into_iter()
                .find(|window| window.browser().place() == Location::Folder(shown.clone()))
                .unwrap_or_else(|| panic!("no window at docs"));
            until("docs is listed", || {
                names(&window).iter().any(|name| name == "guide")
            });
            let position = (0..window.browser().items().n_items())
                .find(|position| {
                    window
                        .browser()
                        .items()
                        .item(*position)
                        .and_downcast::<atomos_files::item::Item>()
                        .is_some_and(|item| item.name() == "guide")
                })
                .unwrap_or_else(|| panic!("guide not listed"));
            let grid: gtk::GridView = super::part(&window, "grid");
            grid.emit_by_name::<()>("activate", &[&position]);
            until("guide opens", || {
                window.browser().place() == Location::Folder(shown.join("guide"))
            });
            closed_all(application);
        },
    );
    assert_eq!(code, glib::ExitCode::SUCCESS);
    let seen = seen.borrow().clone();
    let mut given = vec![Location::Folder(folder.clone()), Location::Folder(docs)];
    given.sort_by_key(|place| format!("{place:?}"));
    assert_eq!(seen.first(), Some(&given));
    let mut with_home = given;
    with_home.push(Location::Folder(home));
    with_home.sort_by_key(|place| format!("{place:?}"));
    assert_eq!(seen.get(1), Some(&with_home));
}

/// Runs the application with `arguments`, and calls `body` once its first
/// window is added; the run ends when every window is closed. The exit
/// code.
fn run(arguments: &[&str], body: impl FnOnce(&adw::Application) + 'static) -> glib::ExitCode {
    let application = registered();
    assert!(
        windows(&application).is_empty(),
        "windows left by earlier tests"
    );
    let held = application.clone();
    let body = RefCell::new(Some(body));
    let handler = application.connect_window_added(move |_, _| {
        if let Some(body) = body.borrow_mut().take() {
            let held = held.clone();
            glib::idle_add_local_once(move || body(&held));
        }
    });
    let mut all = vec!["atomos-files"];
    all.extend_from_slice(arguments);
    let code = application.run_with_args(&all);
    application.disconnect(handler);
    code
}

/// Closes every window of the application, and waits until they are gone.
fn closed_all(application: &adw::Application) {
    for shown in application.windows() {
        shown.close();
    }
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !application.windows().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the windows did not close"
        );
        glib::MainContext::default().iteration(true);
    }
}

/// A directory the C library cannot take leaves the messages as written.
fn translations() {
    application::translate_from(Path::new("in\0valid"));
    assert_eq!(messages::translated(messages::HOME), "Home");
}
