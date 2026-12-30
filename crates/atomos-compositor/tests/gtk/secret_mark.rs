// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret's mark, offered over Wayland: a GTK client that copies through
//! the kit as a secret offers the mark beside its text, and one that copies
//! as GTK does offers the text alone (decision 0303, item 7).

use gtk::prelude::{GtkWindowExt as _, WidgetExt as _};

use super::common::keyboard::us;
use super::{
    CLIENT, PATIENCE, ended, lines_of, listening, rerun_as_client, small_session, turned_until,
    typed,
};

/// What the copying client of the marking tests copies.
const COPIED_SECRET: &str = "hunter2";

/// The key the copying client copies at: `A`, released.
const COPY_KEY: u32 = 30;

/// The client that copies, `marked` where it copies through the kit as a
/// secret ([`atomos_desktop_kit::clipboard::copy_secret`]) and plain text
/// alone where not, as GTK copies: a window of its own that says `ready`
/// once it has the keyboard, and at each key let go copies
/// [`COPIED_SECRET`], for that key's serial, and says `copied`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn copying_client(marked: bool) {
    gtk::init().expect("GTK on the compositor's display");
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    let keys = gtk::EventControllerKey::new();
    let copier = window.clone();
    keys.connect_key_released(move |_, _, _, _| {
        if marked {
            atomos_desktop_kit::clipboard::copy_secret(&copier, COPIED_SECRET)
                .expect("the secret copied");
        } else {
            copier.clipboard().set_text(COPIED_SECRET);
        }
        println!("copied");
    });
    window.add_controller(keys);
    window.connect_is_active_notify(|window| {
        if window.is_active() {
            println!("ready");
        }
    });
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The client that is offered the copy: a window of its own that says
/// `ready` once it has the keyboard, and `offered` with every mime type the
/// compositor offers it, as it receives them, at each change of its
/// clipboard -- the types another program's copy is offered under over
/// Wayland, as the window a person pastes into and the clipboard's history
/// are offered them.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn offered_client() {
    gtk::init().expect("GTK on the compositor's display");
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    window.clipboard().connect_changed(|clipboard| {
        let types: Vec<String> = clipboard
            .formats()
            .mime_types()
            .iter()
            .map(ToString::to_string)
            .collect();
        println!("offered {}", types.join(" "));
    });
    window.connect_is_active_notify(|window| {
        if window.is_active() {
            println!("ready");
        }
    });
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// Which client of the marking tests a started binary is: the value of
/// [`CLIENT`] it was started with.
const MARKED_COPIER: &str = "marked copier";
const PLAIN_COPIER: &str = "plain copier";
const OFFERED: &str = "offered";

/// Runs the client [`CLIENT`] names, where it names one of the marking
/// tests'; whether it did.
fn as_a_marking_client() -> bool {
    match std::env::var(CLIENT).as_deref() {
        Ok(MARKED_COPIER) => copying_client(true),
        Ok(PLAIN_COPIER) => copying_client(false),
        Ok(OFFERED) => offered_client(),
        _ => return false,
    }
    true
}

/// The mime types a second client is offered over Wayland for what the
/// copying client `role` ([`MARKED_COPIER`] or [`PLAIN_COPIER`]) copied
/// at a key of its own, once they include plain text; what went wrong,
/// with what each client said, where they never do.
fn offered_over_wayland(test: &str, role: &str) -> Result<Vec<String>, String> {
    // The test by its whole name, as the test binary lists it: a bare name
    // matches no test of this module under `--exact`.
    let test = &format!("secret_mark::{test}");
    let (runtime, listener) = listening();
    let display = runtime.path().join("wayland-0");
    let mut session = small_session(us());
    // Each client started as the shell's launcher starts an app the person
    // chose, with a token of its own: its window takes the keyboard as it
    // shows on that ground alone (R22.88).
    let copier_token = super::common::launcher::token(&mut session);
    let mut copying = rerun_as_client(
        &runtime,
        &display,
        test,
        (CLIENT, role),
        Some(&copier_token),
    );
    let (copier_heard, copier_reader) = lines_of(&mut copying);
    let mut copier_lines = Vec::new();
    let ready = turned_until(
        &mut session,
        &listener,
        &copier_heard,
        &mut copier_lines,
        |_, lines| lines.iter().any(|line| line == "ready"),
    );
    if ready {
        typed(&mut session, COPY_KEY, true);
        typed(&mut session, COPY_KEY, false);
    }
    let copied = ready
        && turned_until(
            &mut session,
            &listener,
            &copier_heard,
            &mut copier_lines,
            |_, lines| lines.iter().any(|line| line == "copied"),
        );
    // The second client, a home and runtime of its own, on the same
    // display: launched by a token of its own, its window, shown last,
    // takes the keyboard, and with it the selection is offered to it.
    let other = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut offered_to = copied.then(|| {
        let offered_token = super::common::launcher::token(&mut session);
        rerun_as_client(
            &other,
            &display,
            test,
            (CLIENT, OFFERED),
            Some(&offered_token),
        )
    });
    let mut offered_lines = Vec::new();
    let mut offered_reader = None;
    let types = offered_to.as_mut().and_then(|child| {
        let (heard, reader) = lines_of(child);
        offered_reader = Some(reader);
        turned_until(
            &mut session,
            &listener,
            &heard,
            &mut offered_lines,
            |_, lines| {
                lines
                    .iter()
                    .any(|line| line.starts_with("offered ") && line.contains("text/plain"))
            },
        )
        .then(|| {
            offered_lines
                .iter()
                .rev()
                .find(|line| line.starts_with("offered ") && line.contains("text/plain"))
                .map_or_else(Vec::new, |line| {
                    line.split(' ').skip(1).map(str::to_owned).collect()
                })
        })
    });
    let copier_said = ended(copying);
    let _joined = copier_reader.join();
    let offered_said = offered_to.map_or_else(String::new, ended);
    if let Some(reader) = offered_reader {
        let _joined = reader.join();
    }
    types.ok_or_else(|| {
        format!(
            "ready {ready}, copied {copied}; the copier {copier_lines:?}, {copier_said}; \
             the other client {offered_lines:?}, {offered_said}"
        )
    })
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// A secret an app copies through the kit, at a key of its own, is offered
/// to another client of the compositor -- the window focused next, as the
/// one a person pastes into and the clipboard's history are -- over
/// Wayland under its text and the mark, `x-kde-passwordManagerHint`, which
/// the compositor and the history read (decision 0303, item 7): the mark
/// leaves the app, not only its own clipboard's answer.
#[test]
fn a_secret_copied_through_the_kit_is_offered_to_another_client_with_its_mark() {
    if as_a_marking_client() {
        return;
    }
    let offered = offered_over_wayland(
        "a_secret_copied_through_the_kit_is_offered_to_another_client_with_its_mark",
        MARKED_COPIER,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert!(
        offered
            .iter()
            .any(|offered| offered == atomos_wayland_protocols::selection::SECRET_MARK),
        "the secret is offered without its mark: {offered:?}"
    );
    assert!(
        offered
            .iter()
            .any(|offered| offered == "text/plain;charset=utf-8"),
        "{offered:?}"
    );
}

/// Verifies: R22.37. Technique: fault-injection. Oracle: specification.
///
/// The breaker of the test above: the marking ignored -- the same text
/// copied as GTK copies it, plain --, another client is offered the text
/// and no mark, so that the test above tells a marked copy from an
/// unmarked one over the wire.
#[test]
fn a_text_copied_plainly_is_offered_to_another_client_without_a_mark() {
    if as_a_marking_client() {
        return;
    }
    let offered = offered_over_wayland(
        "a_text_copied_plainly_is_offered_to_another_client_without_a_mark",
        PLAIN_COPIER,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert!(
        !offered
            .iter()
            .any(|offered| offered == atomos_wayland_protocols::selection::SECRET_MARK),
        "a mark nobody gave is offered: {offered:?}"
    );
    assert!(
        offered
            .iter()
            .any(|offered| offered == "text/plain;charset=utf-8"),
        "{offered:?}"
    );
}
