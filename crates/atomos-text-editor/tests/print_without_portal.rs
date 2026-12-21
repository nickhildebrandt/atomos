// SPDX-License-Identifier: GPL-3.0-or-later

//! Printing where the print portal cannot be reached, as in a sandbox
//! whose session bus is gone: GTK is told to use its portals
//! (`GDK_DEBUG=portals`), and the session bus is a socket that is not
//! there. GTK's print operation then answers its run with the error at
//! once and never ends through `done` (GTK 4.18
//! `gtk/print/gtkprintoperation-portal.c`, `create_portal_data`): the print
//! says the failure rather than waiting for ever. A target of its own, its
//! process's environment being the case.

use std::ffi::OsString;
use std::future::Future;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::picture;
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::document::Document;
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::page::Page;
use atomos_text_editor::print::{self, Error};
use atomos_text_editor::settings;

fn main() -> ExitCode {
    // A socket in a directory nobody makes: the bus is not there. At a
    // short path of its own, not under CARGO_TARGET_TMPDIR, which a
    // socket's address does not hold wherever the checkout lies (§5d rule
    // 31).
    let bus = OsString::from("unix:path=/nonexistent/atomos-text-editor/no-bus");
    Harness::new(vec![Test::new(
        "a_print_whose_portal_cannot_be_reached_says_so_and_ends",
        portal_unreachable,
    )])
    .schemas(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"))
    .environment("GDK_DEBUG", "default-settings:portals")
    .environment("DBUS_SESSION_BUS_ADDRESS", bus)
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// What `future` gives, run on the main loop until it ends, within an
/// answer's bound: a print that waits for ever fails here.
fn ended_within_bound<T: 'static>(what: &str, future: impl Future<Output = T> + 'static) -> T {
    let slot = std::rc::Rc::new(std::cell::RefCell::new(None));
    let given = slot.clone();
    glib::spawn_future_local(async move {
        let value = future.await;
        given.replace(Some(value));
    });
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while slot.borrow().is_none() {
        assert!(
            Instant::now() < deadline,
            "{what} did not end within an answer's bound"
        );
        if !context.iteration(false) {
            std::thread::yield_now();
        }
    }
    slot.take().unwrap_or_else(|| panic!("{what} gave nothing"))
}

/// Printing where the print portal cannot be reached ends at once with
/// GTK's error, and the page says it in an alert: the document could not
/// be printed, and GTK's reason.
fn portal_unreachable() {
    let drafts = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let document = Document::new(drafts.path());
    document.set_text("printed nowhere\n");
    let page = Page::new(&document, &gio::Settings::new(settings::SCHEMA));
    let window = adw::Window::new();
    window.set_default_size(640, 480);
    window.set_content(Some(&page));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));

    let printing = {
        let window = window.clone().upcast::<gtk::Window>();
        let page = page.clone();
        async move { print::print(&window, &page).await }
    };
    let reason = match ended_within_bound("the print", printing) {
        Err(Error::Print(Some(error))) => {
            assert!(!error.message().trim().is_empty(), "GTK gave no reason");
            Error::Print(Some(error)).told()
        }
        other => panic!("a print without its portal gave {other:?}"),
    };

    let paged = page.clone();
    ended_within_bound("the page's print", async move { paged.print().await });
    let alert = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("the failed print was not said"));
    assert_eq!(
        alert.heading().map(|heading| heading.to_string()),
        Some(translated(messages::PRINT_FAILED))
    );
    assert_eq!(
        alert.body().as_str(),
        reason,
        "the alert does not give GTK's reason"
    );
    alert.force_close();
    document.set_modified(false);
    window.destroy();
}
