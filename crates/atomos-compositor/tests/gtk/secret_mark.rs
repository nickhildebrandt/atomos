// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret over Wayland between real GTK clients: one that copies
//! through the kit as a secret offers the mark beside its text, and one
//! that copies as GTK does offers the text alone (decision 0303, item 7);
//! the selection of a revealed password field is offered to no other
//! client, and a secret copied through the kit is pasted by Ctrl+V in
//! another app, the compositor's gate passed by the key (the owner's
//! D-20261227-2253-3, decision 0303's amendment of 2026-12-31).

use gtk::prelude::{
    Cast as _, CastNone as _, EditableExt as _, EventControllerExt as _, GtkWindowExt as _,
    ObjectExt as _, WidgetExt as _,
};

use super::common::keyboard::us;
use super::{
    CLIENT, PATIENCE, ended, handed_chord, lines_of, listening, rerun_as_client, small_session,
    turned_until,
};

/// What the copying client of the marking tests copies.
const COPIED_SECRET: &str = "hunter2";

/// The key the copying client copies at: `A`, released.
const COPY_KEY: u32 = 30;

/// The key the selecting client reveals its field at, as its eye button
/// does: `F5`, released -- one no text field takes as text.
const REVEAL_KEY: u32 = 63;

/// The keys a person selects a field's whole text by: Ctrl and A.
const SELECT_ALL: [u32; 2] = [29, 30];

/// The keys a person pastes by: Ctrl and V.
const PASTE_CHORD: [u32; 2] = [29, 47];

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

/// The client that selects: a window of its own holding one field -- a
/// password entry with its eye button where `password`, a plain entry
/// where not -- with [`COPIED_SECRET`] in it, focused. It says `ready`
/// once it has the keyboard; at each key let go it reveals the password,
/// as the eye button does, and says `visibility` with whether its text
/// showed before and shows after; and once the person selected text in
/// the field by the field's own keys, which GTK makes the primary
/// selection, it says whether GTK holds that selection (`own primary`)
/// and `selected`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn selecting_client(password: bool) {
    gtk::init().expect("GTK on the compositor's display");
    // The field takes the focus with its text unselected: only the
    // person's keys select it.
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_entry_select_on_focus(false);
    }
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    let field: gtk::Editable = if password {
        gtk::PasswordEntry::builder()
            .show_peek_icon(true)
            .build()
            .upcast()
    } else {
        gtk::Entry::new().upcast()
    };
    field.set_text(COPIED_SECRET);
    window.set_child(Some(&field));
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    let revealed = field.clone();
    keys.connect_key_released(move |_, _, _, _| {
        if let Some(text) = revealed.delegate().and_downcast::<gtk::Text>() {
            // The text's `visibility` property, which the eye button
            // toggles, read by its name: not the widget's being shown.
            let before = text.property::<bool>("visibility");
            text.set_visibility(true);
            let after = text.property::<bool>("visibility");
            println!("visibility {before} -> {after}");
        }
    });
    window.add_controller(keys);
    // The selection is the field's text's own, which GTK makes the primary
    // selection: watched there.
    let text = field.delegate().unwrap_or_else(|| field.clone());
    let watched = text.clone();
    text.connect_notify_local(None, move |_, changed| {
        // A selection made moves either end of it: the cursor, or the bound.
        let moved = matches!(changed.name(), "cursor-position" | "selection-bound");
        if !moved || watched.selection_bounds().is_none() {
            return;
        }
        let watched = watched.clone();
        gtk::glib::idle_add_local_once(move || {
            println!("own primary {}", watched.primary_clipboard().is_local());
            println!("selected");
        });
    });
    let focused = field.clone();
    window.connect_is_active_notify(move |window| {
        if window.is_active() {
            let _focus = focused.grab_focus();
            println!("ready");
        }
    });
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The client that watches the primary selection: a window of its own
/// that says `ready` once it has the keyboard and, once a round trip to
/// the compositor brought in everything it sent before -- the selections
/// it offers with the keyboard among it --, `primary now` with every mime
/// type it is offered the primary selection under -- what a middle click
/// in it would paste.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn primary_watcher() {
    gtk::init().expect("GTK on the compositor's display");
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    window.connect_is_active_notify(|window| {
        if window.is_active() {
            println!("ready");
            let watched = window.clone();
            gtk::glib::idle_add_local_once(move || {
                gtk::prelude::DisplayExt::sync(&watched.display());
                let types: Vec<String> = watched
                    .primary_clipboard()
                    .formats()
                    .mime_types()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                println!("primary now {}", types.join(" "));
            });
        }
    });
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The client that pastes: a window of its own holding a plain entry,
/// focused, that says `ready` once it has the keyboard and `text` with
/// the entry's text at each change of it -- what Ctrl+V pastes into it,
/// as GTK pastes.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn pasting_client() {
    gtk::init().expect("GTK on the compositor's display");
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    let entry = gtk::Entry::new();
    entry.connect_changed(|entry| println!("text {}", entry.text()));
    window.set_child(Some(&entry));
    window.connect_is_active_notify(move |window| {
        if window.is_active() {
            let _focus = entry.grab_focus();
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
const REVEALED_SELECTOR: &str = "revealed selector";
const PLAIN_SELECTOR: &str = "plain selector";
const PRIMARY_WATCHER: &str = "primary watcher";
const PASTER: &str = "paster";

/// Runs the client [`CLIENT`] names, where it names one of the marking
/// tests'; whether it did.
fn as_a_marking_client() -> bool {
    match std::env::var(CLIENT).as_deref() {
        Ok(MARKED_COPIER) => copying_client(true),
        Ok(PLAIN_COPIER) => copying_client(false),
        Ok(OFFERED) => offered_client(),
        Ok(REVEALED_SELECTOR) => selecting_client(true),
        Ok(PLAIN_SELECTOR) => selecting_client(false),
        Ok(PRIMARY_WATCHER) => primary_watcher(),
        Ok(PASTER) => pasting_client(),
        _ => return false,
    }
    true
}

/// One run of two clients of the marking tests on a small session: the
/// first, `first`, started and given `key`, then awaited to say `done`;
/// the second, `second`, started after it and awaited to say `ready`,
/// given the keys `chord` then, and awaited to say a line `wanted` holds
/// of.
struct TwoClients<'a> {
    /// The test by its name in this module, which both clients run as.
    test: &'a str,
    /// The first client's role, the keys it is given -- each chord typed
    /// in turn --, and what it says once done.
    first: (&'a str, &'a [&'a [u32]], &'a str),
    /// The second client's role.
    second: &'a str,
    /// The keys typed together once the second has the keyboard.
    chord: &'a [u32],
    /// The line of the second's awaited.
    wanted: fn(&str) -> bool,
}

impl TwoClients<'_> {
    /// The second client's first line `wanted` holds of, with every line
    /// of each client's; what went wrong, with what each client said, where
    /// it never says one.
    fn run(&self) -> Result<(String, String), String> {
        // The test by its whole name, as the test binary lists it: a bare
        // name matches no test of this module under `--exact`.
        let test = &format!("secret_mark::{}", self.test);
        let (role, chords, done) = self.first;
        let (runtime, listener) = listening();
        let display = runtime.path().join("wayland-0");
        let mut session = small_session(us());
        // Each client started as the shell's launcher starts an app the
        // person chose, with a token of its own: its window takes the
        // keyboard as it shows on that ground alone (R22.88).
        let first_token = super::common::launcher::token(&mut session);
        let mut first =
            rerun_as_client(&runtime, &display, test, (CLIENT, role), Some(&first_token));
        let (first_heard, first_reader) = lines_of(&mut first);
        let mut first_lines = Vec::new();
        let ready = turned_until(
            &mut session,
            &listener,
            &first_heard,
            &mut first_lines,
            |_, lines| lines.iter().any(|line| line == "ready"),
        );
        if ready {
            for chord in chords {
                handed_chord(&mut session, chord);
            }
        }
        let did = ready
            && turned_until(
                &mut session,
                &listener,
                &first_heard,
                &mut first_lines,
                |_, lines| lines.iter().any(|line| line == done),
            );
        // The second client, a home and runtime of its own, on the same
        // display: launched by a token of its own, its window, shown last,
        // takes the keyboard, and with it the selections are offered to it.
        let other = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
        let mut second = did.then(|| {
            let second_token = super::common::launcher::token(&mut session);
            rerun_as_client(
                &other,
                &display,
                test,
                (CLIENT, self.second),
                Some(&second_token),
            )
        });
        let mut second_lines = Vec::new();
        let mut second_reader = None;
        let said = second.as_mut().and_then(|child| {
            let (heard, reader) = lines_of(child);
            second_reader = Some(reader);
            let second_ready = turned_until(
                &mut session,
                &listener,
                &heard,
                &mut second_lines,
                |_, lines| lines.iter().any(|line| line == "ready"),
            );
            if second_ready && !self.chord.is_empty() {
                handed_chord(&mut session, self.chord);
            }
            let wanted = self.wanted;
            (second_ready
                && turned_until(
                    &mut session,
                    &listener,
                    &heard,
                    &mut second_lines,
                    |_, lines| lines.iter().any(|line| wanted(line)),
                ))
            .then(|| second_lines.iter().find(|line| wanted(line)).cloned())
            .flatten()
        });
        let first_said = ended(first);
        let _joined = first_reader.join();
        let second_said = second.map_or_else(String::new, ended);
        if let Some(reader) = second_reader {
            let _joined = reader.join();
        }
        let lines = format!("the first client {first_lines:?}; the second {second_lines:?}");
        said.map(|line| (line, lines)).ok_or_else(|| {
            format!(
                "ready {ready}, done {did}; the first client {first_lines:?}, {first_said}; \
                 the second client {second_lines:?}, {second_said}"
            )
        })
    }
}

/// The mime types a second client is offered over Wayland for what the
/// copying client `role` ([`MARKED_COPIER`] or [`PLAIN_COPIER`]) copied
/// at a key of its own, once they include plain text; what went wrong,
/// with what each client said, where they never do.
fn offered_over_wayland(test: &str, role: &str) -> Result<Vec<String>, String> {
    let (line, _lines) = TwoClients {
        test,
        first: (role, &[&[COPY_KEY]], "copied"),
        second: OFFERED,
        chord: &[],
        wanted: |line| line.starts_with("offered ") && line.contains("text/plain"),
    }
    .run()?;
    Ok(line.split(' ').skip(1).map(str::to_owned).collect())
}

/// The mime types the watching client, given the keyboard after the
/// selecting client `role` ([`REVEALED_SELECTOR`] or [`PLAIN_SELECTOR`])
/// selected its field's text at a key of its own, is offered the primary
/// selection under, with every line of each client's; what went wrong
/// where it never says.
fn primary_offered_after(test: &str, role: &str) -> Result<(Vec<String>, String), String> {
    let (line, lines) = TwoClients {
        test,
        first: (role, &[&[REVEAL_KEY], &SELECT_ALL], "selected"),
        second: PRIMARY_WATCHER,
        chord: &[],
        wanted: |line| line.starts_with("primary now"),
    }
    .run()?;
    let offered = line
        .split(' ')
        .skip(2)
        .filter(|kind| !kind.is_empty())
        .map(str::to_owned)
        .collect();
    Ok((offered, lines))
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

/// Verifies: R22.37. Technique: scenario. Oracle: specification
/// (D-20261227-2253-3: "a shown password's selection is not pasted by the
/// middle button elsewhere").
///
/// A real GTK password entry, revealed as its eye button reveals it, its
/// whole text selected: GTK makes it the primary selection, and the
/// compositor keeps it to that app -- another app given the keyboard next
/// is offered no text to paste by its middle button. This is what tells
/// whether GTK still names the field a password's once it is revealed:
/// the keeping hangs on that alone.
#[test]
fn a_revealed_password_s_selection_is_offered_to_no_other_client() {
    if as_a_marking_client() {
        return;
    }
    let (offered, lines) = primary_offered_after(
        "a_revealed_password_s_selection_is_offered_to_no_other_client",
        REVEALED_SELECTOR,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert!(
        lines.contains("visibility false -> true") && lines.contains("own primary true"),
        "GTK revealed no hidden password, or made no primary selection of it: {lines}"
    );
    assert!(
        !offered.iter().any(|offered| offered.starts_with("text/")),
        "the revealed password's selection is offered to another app: {offered:?}; {lines}"
    );
}

/// Verifies: R22.37. Technique: fault-injection. Oracle: specification.
///
/// The breaker of the test above: the same text selected the same way in
/// a plain entry is offered to the other app under its text, so that the
/// test above tells a kept selection from one the watcher never saw.
#[test]
fn a_plain_field_s_selection_is_offered_to_another_client() {
    if as_a_marking_client() {
        return;
    }
    let (offered, lines) = primary_offered_after(
        "a_plain_field_s_selection_is_offered_to_another_client",
        PLAIN_SELECTOR,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert!(
        lines.contains("own primary true"),
        "GTK made no primary selection of the plain field: {lines}"
    );
    assert!(
        offered
            .iter()
            .any(|offered| offered == "text/plain;charset=utf-8"),
        "{offered:?}; {lines}"
    );
}

/// Verifies: R22.37. Technique: scenario. Oracle: specification
/// (D-20261227-2253-3: "a program gets a copied secret only after a click
/// or key in it").
///
/// A secret copied through the kit in one GTK app is pasted by Ctrl+V into
/// another GTK app's entry: the person's key in it passes the compositor's
/// gate, and GTK's own paste reads the secret whole -- the gate breaks no
/// real toolkit's paste.
#[test]
fn a_secret_copied_through_the_kit_is_pasted_by_ctrl_v_in_another_app() {
    if as_a_marking_client() {
        return;
    }
    let (pasted, lines) = TwoClients {
        test: "a_secret_copied_through_the_kit_is_pasted_by_ctrl_v_in_another_app",
        first: (MARKED_COPIER, &[&[COPY_KEY]], "copied"),
        second: PASTER,
        chord: &PASTE_CHORD,
        wanted: |line| line.starts_with("text ") && line != "text ",
    }
    .run()
    .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(pasted, format!("text {COPIED_SECRET}"), "{lines}");
}
