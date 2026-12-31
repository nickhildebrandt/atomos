// SPDX-License-Identifier: Apache-2.0

//! Show in Files (`atomos_desktop_kit::file_manager`) on a headless display:
//! a folder, and an item's folder, opened in the app that opens folders --
//! here the tests' own, reached by D-Bus activation as Files is, made the
//! default of `inode/directory` --, and a folder no app opens said as an
//! error that names it.
//!
//! The oracle is what the app was asked: D-Bus activation's `Open`, with
//! the folder's address (the Desktop Entry Specification, "D-Bus
//! Activation").

use std::path::Path;
use std::process::ExitCode;

use atomos_desktop_kit::file_manager;
use atomos_desktop_testkit::activation::Handler;
use atomos_desktop_testkit::harness::{Harness, Test};
use gtk::prelude::*;

fn main() -> ExitCode {
    Harness::new(vec![
        Test::new("a_folder_opens_in_the_app_that_opens_folders", folder_shown),
        Test::new(
            "an_item_opens_its_folder_and_the_root_opens_itself",
            item_shown,
        ),
        // After the others: the app of folders they made has left with them.
        Test::new("a_folder_no_app_opens_is_an_error_that_names_it", unshown),
    ])
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A folder of the test's own, holding a folder `inner` that holds a file
/// `notes.txt`.
fn scratch() -> tempfile::TempDir {
    let scratch = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::create_dir(scratch.path().join("inner"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(scratch.path().join("inner/notes.txt"), "notes\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    scratch
}

/// The address of the folder at `path`, as a launcher hands it over.
fn address(path: &Path) -> String {
    gio::File::for_path(path).uri().to_string()
}

/// A folder is opened itself (requirement: Show in Files of a folder;
/// oracle: the address the app is asked to open).
fn folder_shown() {
    let folders =
        Handler::folders().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let scratch = scratch();
    glib::MainContext::default()
        .block_on(file_manager::show_folder(
            None,
            &gio::File::for_path(scratch.path()),
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(folders.opened(1), [vec![address(scratch.path())]]);
}

/// An item -- a file, a folder -- opens its folder, not itself; the root,
/// which is no folder's, opens itself (requirement: Show in Files of an
/// item; technique: partition by the item's place; oracle: the addresses
/// the app is asked to open).
fn item_shown() {
    let folders =
        Handler::folders().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let scratch = scratch();
    let context = glib::MainContext::default();
    let shown = |item: &Path| {
        context
            .block_on(file_manager::show_item(None, &gio::File::for_path(item)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    let inner = scratch.path().join("inner");
    shown(&inner.join("notes.txt"));
    shown(&inner);
    shown(Path::new("/"));
    assert_eq!(
        folders.opened(3),
        [
            vec![address(&inner)],
            vec![address(scratch.path())],
            vec![address(Path::new("/"))],
        ]
    );
}

/// Where no app opens folders -- the one the tests before made the default
/// gone with them --, the folder is not shown: the error names it
/// and keeps GTK's cause, that the launch failed (requirement: a failure
/// said; oracle: the error's folder, its text and its source's kind).
fn unshown() {
    // The tests before made an app the default of folders, and none is
    // now: it left whole as it was dropped.
    assert!(
        gio::AppInfo::default_for_type("inode/directory", false).is_none(),
        "the app of folders outlived its test"
    );
    let scratch = scratch();
    let error = glib::MainContext::default()
        .block_on(file_manager::show_folder(
            None,
            &gio::File::for_path(scratch.path()),
        ))
        .err()
        .unwrap_or_else(|| panic!("a folder no app opens was shown"));
    assert_eq!(error.folder, address(scratch.path()));
    // The text names no folder (CONTRIBUTING §12d): the address is the
    // field's alone.
    assert_eq!(
        error.to_string(),
        "a folder could not be opened in the app that opens folders"
    );
    assert!(
        error.source.matches(gtk::DialogError::Failed),
        "GTK's cause was not kept: {:?}",
        error.source
    );
}
