// SPDX-License-Identifier: Apache-2.0

//! What an app copies as a secret, on a headless display: the content of a
//! secret -- its text and the mark beside it --, put on a window's
//! clipboard; and a guarded password entry's copy and cut, by its keys'
//! signals and its context menu's actions alike, while its text is hidden
//! and while it is shown, against the same entry unguarded, which is the
//! breaker: GTK copies a shown password unmarked.
//!
//! What is copied is read here as the app's own clipboard holds it, which
//! GDK answers within the process: the tests' headless Weston serves no
//! seat, so no copy here reaches another client (a second connection to
//! it has no seat, and is offered nothing). That the mark leaves the app
//! over Wayland is held on the desktop's compositor, with a seat and a
//! second client focused next: `atomos-compositor`'s
//! `a_secret_copied_through_the_kit_is_offered_to_another_client_with_its_mark`
//! and its breaker (tests/gtk.rs).

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;

use std::process::ExitCode;

use adw::prelude::*;
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::clipboard::{self, SECRET};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until};
use atomos_error::said;
use atomos_wayland_protocols::selection::SECRET_MARK;

use app::{in_window, unwarned};

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("ClipboardTest"),
    name: "Clipboard Test",
    summary: "Tests the kit's clipboard",
    about: Label::new("_About Clipboard Test"),
    domain: "atomos-clipboard-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "GTK",
            point: Point::Release("4.18"),
            licence: Licence::Lgpl21OrLater,
        },
        copyright: "Copyright The GTK Authors",
        authors: &["The GTK Team"],
    },
    sources: &[],
    manual: "desktop/clipboard-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// The password the entries hold.
const PASSWORD: &str = "correct horse battery staple";

/// What the clipboard holds before an entry is asked to copy: ordinary
/// text, unmarked.
const BEFORE: &str = "copied before";

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "a_secret_is_offered_as_its_text_with_the_mark_beside_it",
            secret_offered,
        ),
        Test::new(
            "a_hidden_password_is_neither_copied_nor_cut_by_its_keys_or_its_menu",
            hidden_kept,
        ),
        Test::new(
            "a_shown_password_is_copied_and_cut_as_a_secret_by_its_keys_and_its_menu",
            shown_marked,
        ),
        Test::new(
            "an_unguarded_password_entry_shown_copies_its_password_unmarked",
            unguarded_unmarked,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The text the clipboard of `widget` holds.
fn held_text(widget: &impl IsA<gtk::Widget>) -> Option<String> {
    glib::MainContext::default()
        .block_on(widget.as_ref().clipboard().read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(String::from)
}

/// What the clipboard of `widget` offers under `mime`, read whole.
fn held_bytes(widget: &impl IsA<gtk::Widget>, mime: &str) -> Vec<u8> {
    let context = glib::MainContext::default();
    let (stream, offered) = context
        .block_on(
            widget
                .as_ref()
                .clipboard()
                .read_future(&[mime], glib::Priority::DEFAULT),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(offered, mime);
    let read = gio::MemoryOutputStream::new_resizable();
    context
        .block_on(read.splice_future(
            &stream,
            gio::OutputStreamSpliceFlags::CLOSE_SOURCE | gio::OutputStreamSpliceFlags::CLOSE_TARGET,
            glib::Priority::DEFAULT,
        ))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    read.steal_as_bytes().to_vec()
}

/// Whether the clipboard of `widget` holds content marked as a secret.
fn offers_the_mark(widget: &impl IsA<gtk::Widget>) -> bool {
    clipboard::is_secret(&widget.as_ref().clipboard().formats())
}

/// The check every copy of a secret is held to: the clipboard of `widget`
/// holds `text`, and marked as a secret; what is wrong, where it is not.
fn held_as_secret(widget: &impl IsA<gtk::Widget>, text: &str) -> Result<(), String> {
    let held = held_text(widget);
    if held.as_deref() != Some(text) {
        return Err(format!("the clipboard holds {held:?}, not the secret"));
    }
    if !offers_the_mark(widget) {
        return Err(format!(
            "the secret is offered without the mark, as {:?}",
            widget.as_ref().clipboard().formats().mime_types()
        ));
    }
    Ok(())
}

/// A password entry holding [`PASSWORD`], all of it selected, in a window,
/// guarded where `guarded`; the clipboard holding [`BEFORE`], unmarked;
/// and the entry's text, whose signals its keys emit.
fn guarded_entry(guarded: bool) -> (adw::ApplicationWindow, gtk::PasswordEntry, gtk::Text) {
    let entry = gtk::PasswordEntry::builder().show_peek_icon(true).build();
    if guarded {
        clipboard::guard(&entry);
    }
    let window = in_window(&PROGRAM, &entry, 320, 120);
    entry.set_text(PASSWORD);
    let text = entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("a password entry types into a text"));
    assert!(text.grab_focus());
    text.select_region(0, -1);
    entry.clipboard().set_text(BEFORE);
    drained();
    assert_eq!(held_text(&entry).as_deref(), Some(BEFORE));
    assert!(!offers_the_mark(&entry));
    (window, entry, text)
}

/// Shows the entry's text, as its context menu's Show Text does.
fn revealed(text: &gtk::Text) {
    text.activate_action("misc.toggle-visibility", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(text.is_visible());
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A secret put on a window's clipboard is offered as its text -- read
/// back whole -- and under the mark, which serves the value `secret`
/// within the app.
fn secret_offered() {
    let label = gtk::Label::new(None);
    let window = in_window(&PROGRAM, &label, 160, 80);
    clipboard::copy_secret(&label, PASSWORD).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the secret to be marked on the clipboard", || {
        offers_the_mark(&label)
    });
    assert_eq!(held_as_secret(&label, PASSWORD), Ok(()));
    let formats = label.clipboard().formats();
    assert!(
        formats.contain_mime_type("text/plain;charset=utf-8"),
        "{:?}",
        formats.mime_types()
    );
    assert_eq!(held_bytes(&label, SECRET_MARK), SECRET);
    assert_eq!(SECRET, b"secret");
    window.destroy();
    unwarned();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// While its text is hidden, a guarded entry's copy and cut -- the
/// signals its keys emit, the actions its context menu's items run --
/// leave the clipboard as it was and the password in the entry. GTK alone
/// refuses a hidden copy and cut too (`gtktext.c`:4346-4396, 4.18.6), so
/// this holds GTK's behaviour, which the guard repeats rather than proves
/// the guard: the shown half, [`shown_marked`] against
/// [`unguarded_unmarked`], is what shows the guard at work.
fn hidden_kept() {
    let (window, entry, text) = guarded_entry(true);
    text.emit_by_name::<()>("copy-clipboard", &[]);
    text.emit_by_name::<()>("cut-clipboard", &[]);
    for action in ["clipboard.copy", "clipboard.cut"] {
        // GTK disables them while the text is hidden; the action is there,
        // and running it does nothing.
        assert!(text.activate_action(action, None).is_ok(), "{action}");
    }
    drained();
    assert_eq!(held_text(&entry).as_deref(), Some(BEFORE));
    assert!(!offers_the_mark(&entry));
    assert_eq!(entry.text(), PASSWORD);
    window.destroy();
    unwarned();
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// Shown, a guarded entry's copy -- by its key's signal and by its context
/// menu's action -- puts the password on the clipboard marked as a
/// secret; its cut does too and takes the password out of the entry, one
/// step of its undo history, or nothing where the entry is not editable;
/// with nothing selected, it copies nothing.
fn shown_marked() {
    for (asked, cut) in [
        (CopyAsked::Signal("copy-clipboard"), false),
        (CopyAsked::Action("clipboard.copy"), false),
        (CopyAsked::Signal("cut-clipboard"), true),
        (CopyAsked::Action("clipboard.cut"), true),
    ] {
        let (window, entry, text) = guarded_entry(true);
        revealed(&text);
        text.select_region(0, -1);
        asked.ask(&text);
        drained();
        assert_eq!(held_as_secret(&entry, PASSWORD), Ok(()), "{asked:?}");
        assert_eq!(entry.text(), if cut { "" } else { PASSWORD }, "{asked:?}");
        if cut {
            // One step of the undo history, as GTK's own cut: undone, the
            // password is back.
            text.activate_action("text.undo", None)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            assert_eq!(entry.text(), PASSWORD, "{asked:?}");
        }
        window.destroy();
    }
    // Shown and not editable, a cut copies as a secret and takes nothing
    // out, as GTK's cut of a text that cannot change.
    let (window, entry, text) = guarded_entry(true);
    revealed(&text);
    text.set_editable(false);
    text.select_region(0, -1);
    text.emit_by_name::<()>("cut-clipboard", &[]);
    drained();
    assert_eq!(held_as_secret(&entry, PASSWORD), Ok(()));
    assert_eq!(entry.text(), PASSWORD);
    window.destroy();
    // Shown with nothing selected, a copy leaves the clipboard as it was.
    let (window, entry, text) = guarded_entry(true);
    revealed(&text);
    text.select_region(0, 0);
    text.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    assert_eq!(held_text(&entry).as_deref(), Some(BEFORE));
    assert!(!offers_the_mark(&entry));
    window.destroy();
    unwarned();
}

/// Verifies: R22.37. Technique: fault-injection. Oracle: specification.
///
/// The marking ignored -- the same entry without the guard --, the shown
/// password is copied as GTK copies it, plain text alone: the check that
/// holds the guarded copies goes red, naming the missing mark.
fn unguarded_unmarked() {
    let (window, entry, text) = guarded_entry(false);
    revealed(&text);
    text.select_region(0, -1);
    text.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    let found = held_as_secret(&entry, PASSWORD);
    assert!(
        found
            .as_ref()
            .is_err_and(|wrong| wrong.starts_with("the secret is offered without the mark")),
        "{found:?}"
    );
    window.destroy();
    unwarned();
}

/// How a copy or a cut is asked of an entry's text.
#[derive(Debug, Clone, Copy)]
enum CopyAsked {
    /// By the signal its key emits.
    Signal(&'static str),
    /// By the action its context menu's item runs.
    Action(&'static str),
}

impl CopyAsked {
    /// Asks it of `text`.
    fn ask(self, text: &gtk::Text) {
        match self {
            Self::Signal(signal) => text.emit_by_name::<()>(signal, &[]),
            Self::Action(action) => text
                .activate_action(action, None)
                .unwrap_or_else(|error| panic!("{}", said(&error))),
        }
    }
}
