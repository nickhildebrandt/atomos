// SPDX-License-Identifier: GPL-3.0-or-later

//! The close dialog (requirement: the frozenclients block, roadmap M22.283;
//! gnome-shell's `CloseDialog` as its oracle): shown while the compositor
//! tells a window whose client does not answer, titled by the window's app,
//! Wait focused and the default; each choice handed to the compositor for
//! the window told, and none without one; hidden again when the compositor
//! tells none. Technique: state transition over the told window (none, one,
//! another, none) and the person's three ways out (Wait, Escape, Force
//! Quit).

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_shell::close_dialog::CloseDialog;
use atomos_shell::connection::Request;
use atomos_shell::role::Role;
use atomos_shell_model::desktop::{Client, Event};

use crate::{looks, registered, state, test, texts, told, window};

pub(crate) fn close_dialog_tests() -> Vec<Test> {
    vec![
        test(
            "close_dialog::shown_over_a_window_that_does_not_answer",
            shown_over_a_window_that_does_not_answer,
        ),
        test("close_dialog::started_hidden", started_hidden),
    ]
}

fn shown_over_a_window_that_does_not_answer() {
    let application = registered();
    let (state, asked) = state();
    let dialog = CloseDialog::new(&application, &state);
    assert!(!dialog.is_visible(), "no window told, no dialog");
    let mut client = Client::new();
    told(
        &state,
        &mut client,
        vec![
            window(1, "test.atomos.Files", "Home", 0),
            window(2, "xterm", "", 0),
            Event::CloseDialog { window: 1 },
        ],
    );
    assert!(dialog.is_visible());
    // Named by the installed app's name, in gnome-shell's words.
    assert_eq!(state.close_dialog_title(), "“Files” Is Not Responding");
    assert_eq!(dialog.title().as_deref(), Some("“Files” Is Not Responding"));
    let shown = texts(&dialog);
    for text in [
        "“Files” Is Not Responding",
        "You may choose to wait a short while for it to continue or force the app to quit \
         entirely",
        "Force Quit",
        "Wait",
    ] {
        assert!(shown.contains(&text.to_owned()), "{text:?} in {shown:?}");
    }
    // Wait is focused and the default: Return never ends the app.
    let focused = gtk::prelude::GtkWindowExt::focus(&dialog)
        .and_downcast::<gtk::Button>()
        .expect("a button focused");
    assert_eq!(focused.label().as_deref(), Some("Wait"));
    let default = dialog
        .default_widget()
        .and_downcast::<gtk::Button>()
        .expect("a default button");
    assert_eq!(default.label().as_deref(), Some("Wait"));
    looks(&dialog, "close-dialog");
    // Each way out hands the window told to the compositor.
    dialog.wait();
    assert!(dialog.activate_action("window.close", None).is_ok());
    dialog.force_quit();
    assert_eq!(
        *asked.borrow(),
        [
            Request::WaitForWindow(1),
            Request::WaitForWindow(1),
            Request::ForceQuitWindow(1),
        ]
    );
    // Another window told: named by its identifier, there being no app
    // installed of it and no title.
    told(&state, &mut client, vec![Event::CloseDialog { window: 2 }]);
    assert_eq!(state.close_dialog_title(), "“xterm” Is Not Responding");
    // None told: hidden, and a choice made now names nothing.
    told(&state, &mut client, vec![Event::CloseDialog { window: 0 }]);
    assert!(!dialog.is_visible());
    assert_eq!(state.close_dialog_title(), "");
    asked.borrow_mut().clear();
    dialog.wait();
    dialog.force_quit();
    assert!(asked.borrow().is_empty(), "{:?}", asked.borrow());
    dialog.destroy();
}

fn started_hidden() {
    let application = registered();
    let _state = atomos_shell::application::start(
        &application,
        Role::CloseDialog,
        None,
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    let shown: Vec<CloseDialog> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<CloseDialog>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(!shown[0].is_visible());
    for window in shown {
        window.destroy();
    }
}
