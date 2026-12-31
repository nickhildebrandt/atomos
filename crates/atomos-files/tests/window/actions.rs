// SPDX-License-Identifier: GPL-3.0-or-later

//! The application's actions the person's search service activates over
//! the session bus (`atomos-search serve`, roadmap M22.48): a launcher's
//! `org.freedesktop.Application.ActivateAction` at Files's name, as the
//! service hands over the shell's `ActivateResult` and `LaunchSearch` --
//! a file's URI opened, a folder in Files, any other file in its type's
//! app, the token of the person's act handed on to it, a URI of no file of
//! the home refused; and a window of the home folder searching for the
//! terms.

use std::path::Path;

use adw::prelude::*;
use atomos_activation::{Activation, Request};
use atomos_desktop_testkit::activation::{self, App, TOKEN, tokens};
use atomos_desktop_testkit::harness::Test;
use atomos_files::application::{OPEN_FILE, SEARCH};
use atomos_files::launcher::{Refusal, path_of};
use atomos_files::settings::SCHEMA;
use atomos_files_model::location::Location;

use super::application::windows;
use super::operations::{VIEWER, apps};
use super::{AtHome, browser_of, drained, registered, said, scratch, until};

/// The tests of the actions the search service activates.
pub(crate) fn action_tests() -> Vec<Test> {
    vec![
        Test::new("open_file_opens_a_file_in_its_type_s_app", file_opened),
        Test::new(
            "open_file_opens_a_folder_in_a_window_of_files",
            folder_opened,
        ),
        Test::new("open_file_refuses_a_uri_of_no_file_of_the_home", refused),
        Test::new(
            "search_opens_the_home_folder_searching_for_the_terms",
            searched,
        ),
    ]
}

/// Destroys every window of Files.
fn windows_closed(application: &adw::Application) {
    for window in windows(application) {
        window.destroy();
    }
    drained();
}

/// The URI of `path`, as GIO spells it.
fn uri(path: &Path) -> String {
    gio::File::for_path(path).uri().to_string()
}

/// Activates the application's action `name` with `parameter`, as the
/// search service does: `ActivateAction` on the session bus, at Files's
/// name and path, on the grounds `activation` says.
#[track_caller]
fn action_activated(name: &str, parameter: &glib::Variant, activation: Activation) {
    activation::ask(
        SCHEMA.word(),
        Request::Action {
            name,
            parameter: Some(parameter),
        },
        activation,
    )
    .unwrap_or_else(|error| panic!("{name} {parameter}: {}", said(&error)));
}

/// [`OPEN_FILE`] activated for `uri`, with the token `token` -- the empty
/// string for none --, as the search service hands a result: the token in
/// the parameter, none in the platform data.
#[track_caller]
fn opened_from_the_search(uri: &str, token: &str) {
    action_activated(OPEN_FILE, &(uri, token).to_variant(), Activation::Tokenless);
}

/// Verifies: decision 0262, M22.48. Technique: partition. Oracle:
/// observation.
///
/// `open-file` with a file's URI opens it in its type's app by D-Bus
/// activation, `Open` with the URI as given and the token of the person's
/// act handed on under both keys -- none where the search handed none
/// (the rulebook's R22.88) --; a file whose type no app opens and a file
/// gone open nothing; an app that refuses is asked, and nothing else
/// fails.
fn file_opened() {
    apps();
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let application = registered();
    let before = windows(&application).len();
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    for nothing in [uri(&folder.join("data.bin")), uri(&folder.join("gone.txt"))] {
        opened_from_the_search(&nothing, TOKEN);
    }
    let notes = uri(&folder.join("notes.txt"));
    opened_from_the_search(&notes, TOKEN);
    until("the app is asked to open", || !viewer.opened().is_empty());
    // The app refuses: it is asked, and the journal's line is all.
    viewer.refuse(true);
    opened_from_the_search(&notes, "");
    until("the app is asked again", || viewer.opened().len() == 2);
    drained();
    let asked: Vec<_> = viewer
        .opened()
        .into_iter()
        .map(|(uris, data)| (uris, tokens(&data)))
        .collect();
    let token = Some(TOKEN.to_owned());
    assert_eq!(
        asked,
        [
            (vec![notes.clone()], (token.clone(), token)),
            (vec![notes], (None, None))
        ]
    );
    assert_eq!(windows(&application).len(), before, "no window opened");
}

/// Verifies: decision 0262, M22.48. Technique: partition. Oracle:
/// observation.
///
/// `open-file` with a folder's URI, and with a link's to a folder, opens a
/// window of Files at it: `Open` asked of Files itself by the launcher,
/// with the token, as any launcher asks it.
fn folder_opened() {
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let application = registered();
    windows_closed(&application);
    let docs = folder.join("docs");
    let link = folder.join("docs-link");
    std::os::unix::fs::symlink(&docs, &link).unwrap_or_else(|error| panic!("{}", said(&error)));
    for shown in [&docs, &link] {
        opened_from_the_search(&uri(shown), TOKEN);
        until("a window at the folder", || {
            windows(&application)
                .iter()
                .any(|window| browser_of(window).place() == Location::Folder(shown.clone()))
        });
    }
    assert_eq!(windows(&application).len(), 2, "one window each");
    windows_closed(&application);
}

/// Verifies: decision 0262, M22.48. Technique: partition. Oracle:
/// specification, observation.
///
/// `open-file` refuses every URI but a `file:` URI of a file beneath the
/// home folder with nothing to resolve -- of another scheme or none, with
/// a dot segment, an empty one or a host, the home itself, a file outside
/// it -- and opens nothing, though each names a text file the viewer would
/// open; the journal's line says which of the three. A URI percent-encoded
/// otherwise than GIO writes it, as the search service writes every
/// reserved character, is read.
fn refused() {
    apps();
    let project = AtHome::project();
    let folder = project.path().to_path_buf();
    let home = glib::home_dir();
    let outside = scratch("outside-");
    let elsewhere = outside.path().join("notes.txt");
    std::fs::write(&elsewhere, "Elsewhere.\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let notes = folder.join("notes.txt");
    let application = registered();
    windows_closed(&application);
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let cases = [
        ("trash:///notes.txt".to_owned(), Refusal::OtherScheme),
        ("notes.txt".to_owned(), Refusal::OtherScheme),
        (
            uri(&folder.join("docs")).replace("/docs", "/docs/../notes.txt"),
            Refusal::OtherSpelling,
        ),
        (
            uri(&notes).replace("/notes.txt", "/./notes.txt"),
            Refusal::OtherSpelling,
        ),
        (
            uri(&notes).replace("/notes.txt", "//notes.txt"),
            Refusal::OtherSpelling,
        ),
        (
            uri(&notes).replace("file:///", "file://elsewhere/"),
            Refusal::OtherSpelling,
        ),
        (uri(&home), Refusal::OutsideHome),
        (uri(&elsewhere), Refusal::OutsideHome),
    ];
    for (given, refusal) in &cases {
        assert_eq!(path_of(&home, given), Err(*refusal), "{given}");
        opened_from_the_search(given, TOKEN);
    }
    drained();
    assert_eq!(path_of(&home, &uri(&notes)), Ok(notes.clone()));
    let encoded = uri(&notes).replace("/notes.txt", "/%6Eotes.txt");
    assert_eq!(path_of(&home, &encoded), Ok(notes));
    let reserved = folder.join("a+b (1).txt");
    let spelt = uri(&folder) + "/a%2Bb%20%281%29.txt";
    assert_eq!(path_of(&home, &spelt), Ok(reserved));
    assert_eq!(viewer.opened().len(), 0, "nothing opened");
    assert_eq!(windows(&application).len(), 0, "no window opened");
    assert_eq!(
        [
            Refusal::OtherScheme,
            Refusal::OtherSpelling,
            Refusal::OutsideHome
        ]
        .map(|refusal| refusal.to_string()),
        [
            "it is not a file: URI",
            "it names its file other than as written",
            "it names no file beneath the home folder",
        ]
    );
}

/// Verifies: decision 0262, M22.48. Technique: partition. Oracle:
/// observation.
///
/// `search` with the shell's terms joined by a space opens a window of the
/// home folder searching for them, the space kept.
fn searched() {
    let application = registered();
    windows_closed(&application);
    // The token in the platform data, as the search service hands it.
    action_activated(SEARCH, &"zebra txt".to_variant(), activation::by_act());
    until("a window searching", || {
        windows(&application).iter().any(|window| {
            browser_of(window).place() == Location::Folder(glib::home_dir())
                && browser_of(window).query() == "zebra txt"
        })
    });
    assert_eq!(windows(&application).len(), 1, "one window");
    // What the person types next refines the search (the review of the
    // block searchfocus, finding 4): the search's entry holds the window's
    // keyboard, its cursor after the terms, and the letters typed -- as
    // GTK's text takes a typed letter, at the cursor -- stand in it and are
    // searched for.
    let window = windows(&application).remove(0);
    let focus = GtkWindowExt::focus(&window)
        .unwrap_or_else(|| panic!("nothing in the window has the keyboard"));
    assert!(
        focus.ancestor(gtk::SearchEntry::static_type()).is_some(),
        "the keyboard is in a {}, not the search's entry",
        focus.type_().name()
    );
    let text = focus
        .downcast::<gtk::Text>()
        .unwrap_or_else(|focus| panic!("the keyboard is in a {}", focus.type_().name()));
    let mut at = text.position();
    text.insert_text("wwww", &mut at);
    text.set_position(at);
    until("the letters searched for", || {
        browser_of(&window).query() == "zebra txtwwww"
    });
    windows_closed(&application);
}
