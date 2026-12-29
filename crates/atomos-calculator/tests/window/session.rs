// SPDX-License-Identifier: GPL-3.0-or-later

//! The session: the windows and their tabs written to the file the program
//! keeps, opened again from it, and what happens where the file cannot be
//! read or written.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::session::{Restored, Session};
use atomos_calculator::settings::View;
use atomos_calculator::window::Window;
use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::workspace::worksheet::{self, KeptWindow};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_journal::Priority;

use super::{drained, fresh_settings, keyed, on, registered, said, toasted, until};

/// A window of the application kept in `session`, presented.
fn kept_window(session: &Session) -> Window {
    let window = Window::new(&registered(), &fresh_settings(), session);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    window
}

/// The windows a session's file holds, none where it cannot be read.
fn on_file(file: &Path) -> Vec<KeptWindow> {
    worksheet::read_windows(file).unwrap_or_default()
}

/// Runs the main context until the session's writes have ended.
fn written(session: &Session) {
    until("the session is written", || !session.is_writing());
}

/// Sets a test directory's permissions.
fn permitted(directory: &Path, mode: u32) {
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A window's tabs, their views and calculations, are written once the
/// changes settle, and opened again from the file: the selected tab
/// selected, and the window's size.
pub(crate) fn written_and_reopened() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    let session = Session::kept_in(file.clone());
    let window = kept_window(&session);
    keyed(&window, "1+1=");
    on(&window).equation().store("kept");
    WidgetExt::activate_action(&window, "win.new-tab", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.set_view(View::Scientific);
    window.set_default_size(800, 600);
    drained();
    until("both tabs are written", || {
        on_file(&file)
            .first()
            .is_some_and(|kept| kept.sheets.len() == 2 && kept.width == 800)
    });
    written(&session);
    let kept = on_file(&file);
    assert_eq!(kept.len(), 1);
    let first = &kept[0];
    assert_eq!(
        (first.selected, first.height, first.maximised),
        (1, 600, false)
    );
    assert_eq!(first.sheets[0].calculations, [Calculation::new("1+1", "2")]);
    assert_eq!(
        first.sheets[1].view,
        atomos_calculator_model::workspace::view::View::Scientific
    );
    window.destroy();
    drained();
    let (reopened, was_kept) =
        application::reopened(&registered(), &fresh_settings(), &Session::kept_in(file));
    assert!(was_kept);
    assert_eq!(reopened.sheets().len(), 2);
    assert_eq!(reopened.view(), View::Scientific, "the selected tab");
    assert_eq!(
        (reopened.default_width(), reopened.default_height()),
        (800, 600)
    );
    assert_eq!(reopened.sheets()[0].history().len(), 1);
    assert_eq!(
        reopened.sheets()[0].equation().variable_names(),
        ["kept"],
        "the variable is restored"
    );
    reopened.destroy();
    drained();
}

/// A window closed among others leaves the session; the last one closed
/// stays in it, and so do all as the application quits, written before
/// quitting returns. A window opened after is kept again, and one opened
/// anew takes the newest state, not the file's.
pub(crate) fn closed_windows() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    let session = Session::kept_in(file.clone());
    let first = kept_window(&session);
    let second = kept_window(&session);
    let third = kept_window(&session);
    // The second close writes while the first close's write is under way:
    // it is written after it.
    first.close();
    third.close();
    drained();
    written(&session);
    assert_eq!(on_file(&file).len(), 1, "the closed windows left");
    second.close();
    drained();
    written(&session);
    assert_eq!(on_file(&file).len(), 1, "the last window stayed");
    let fifth = kept_window(&session);
    let fourth = kept_window(&session);
    keyed(&fourth, "2+2=");
    session.quitting();
    assert!(!session.is_writing(), "quitting leaves no write waiting");
    assert_eq!(on_file(&file).len(), 2, "quitting keeps every window");
    fifth.close();
    fourth.close();
    drained();
    written(&session);
    assert_eq!(on_file(&file).len(), 2, "closing as it quits keeps them");
    std::fs::write(&file, "an older state\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        matches!(session.restore(), Restored::Windows(windows) if windows.len() == 2),
        "the newest state is taken over the file's"
    );
}

/// Ctrl+W on the only tab of the last window closes the window as its
/// close button does: the tab stays in the session.
pub(crate) fn closed_by_its_tab() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    let session = Session::kept_in(file.clone());
    let window = kept_window(&session);
    keyed(&window, "7+7=");
    WidgetExt::activate_action(&window, "win.close-tab", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    written(&session);
    assert!(!window.is_visible());
    let kept = on_file(&file);
    assert_eq!(kept.len(), 1, "the window stays in the session");
    assert_eq!(kept[0].sheets[0].calculations.len(), 1);
}

/// A file that cannot be read is set aside, under a name not taken, the
/// window and the journal say so, and the session is written anew; a
/// session kept nowhere restores nothing.
pub(crate) fn set_aside() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    std::fs::write(&file, "not a session\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let session = Session::kept_in(file.clone());
    let (window, was_kept) = application::reopened(&registered(), &fresh_settings(), &session);
    assert!(!was_kept);
    toasted(&window, "\u{201c}windows.unreadable\u{201d}");
    let unread = journal::awaited(Sought::Failure(
        "the windows of the last session could not be read",
    ));
    assert_eq!(unread.priority, Priority::Warning);
    assert_eq!(
        std::fs::read_to_string(directory.path().join("windows.unreadable")).ok(),
        Some("not a session\n".to_owned())
    );
    keyed(&window, "3+3=");
    until("the session is written anew", || on_file(&file).len() == 1);
    written(&session);
    window.destroy();
    drained();
    std::fs::write(&file, "nor this\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let (window, _) =
        application::reopened(&registered(), &fresh_settings(), &Session::kept_in(file));
    toasted(&window, "\u{201c}windows.unreadable.2\u{201d}");
    let unread = journal::awaited(Sought::Failure(
        "the windows of the last session could not be read",
    ));
    assert_eq!(unread.priority, Priority::Warning);
    assert_eq!(
        std::fs::read_to_string(directory.path().join("windows.unreadable")).ok(),
        Some("not a session\n".to_owned()),
        "the file set aside first is kept"
    );
    window.destroy();
    drained();
    assert!(matches!(
        Session::detached().restore(),
        Restored::Windows(windows) if windows.is_empty()
    ));
}

/// A file that can neither be read nor set aside, every name it may be
/// set aside under taken, is never written over, and the window says so.
pub(crate) fn refused() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    std::fs::write(&file, "nor this\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let taken = std::iter::once("windows.unreadable".to_owned())
        .chain((2..=99).map(|number| format!("windows.unreadable.{number}")));
    for name in taken {
        std::fs::write(directory.path().join(name), "older\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let session = Session::kept_in(file.clone());
    let (window, _) = application::reopened(&registered(), &fresh_settings(), &session);
    toasted(&window, "these windows will not be kept");
    keyed(&window, "4+4=");
    assert!(!session.is_writing(), "no write waits");
    assert_eq!(
        std::fs::read_to_string(&file).ok(),
        Some("nor this\n".to_owned())
    );
    window.destroy();
    drained();
}

/// A write that fails is said in a toast and in the journal, and the next
/// change written once it can be.
pub(crate) fn unsaved() {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    permitted(directory.path(), 0o500);
    let session = Session::kept_in(file.clone());
    let window = kept_window(&session);
    keyed(&window, "5+5=");
    toasted(&window, "The windows could not be kept");
    let failed_write = Sought::Failure("the windows could not be kept");
    let unkept = journal::awaited(failed_write);
    assert_eq!(unkept.priority, Priority::Warning);
    written(&session);
    permitted(directory.path(), 0o700);
    keyed(&window, "6+6=");
    until("the session is written once it can be", || {
        on_file(&file).len() == 1
    });
    written(&session);
    // Every failure of the first writes found, so that the next wait finds
    // the closed window's: the last window's write fails with no window left
    // to say it in, and is said in the journal alone.
    journal::passed_over();
    permitted(directory.path(), 0o500);
    window.close();
    drained();
    written(&session);
    let unshown = journal::awaited(failed_write);
    assert_eq!(unshown.priority, Priority::Warning);
    permitted(directory.path(), 0o700);
    assert_eq!(on_file(&file)[0].sheets[0].calculations.len(), 2);
}

/// A launch that names a view or an equation opens a tab for it in the
/// active window, or in the newest the session kept; one that names
/// neither opens none.
pub(crate) fn launched() {
    let settings = fresh_settings();
    let open = kept_window(&Session::detached());
    let shown = application::launched(&registered(), &settings, &Session::detached(), false);
    assert_eq!(shown, open);
    assert_eq!(shown.sheets().len(), 1);
    let shown = application::launched(&registered(), &settings, &Session::detached(), true);
    assert_eq!(shown.sheets().len(), 2);
    open.destroy();
    drained();
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("windows");
    let session = Session::kept_in(file.clone());
    let window = kept_window(&session);
    until("the window is written", || on_file(&file).len() == 1);
    written(&session);
    window.destroy();
    drained();
    let restored = application::launched(&registered(), &settings, &Session::kept_in(file), true);
    assert_eq!(restored.sheets().len(), 2, "the kept tab and a new one");
    restored.destroy();
    drained();
}
