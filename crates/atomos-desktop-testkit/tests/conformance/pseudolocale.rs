// SPDX-License-Identifier: Apache-2.0

//! The pseudo-locale's checks (R9.8) on planted windows: each says nothing
//! of a window that keeps the rule, and says what breaks one that does not.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{pseudolocale, translations};
use atomos_gettext::{Catalogue, Pseudolocale};
use gtk::glib;

use super::{CONFORMING, app_crate, identified, showing};

/// The pseudo-locale's tests, as the target's harness runs them.
pub(crate) fn pseudolocale_tests() -> Vec<Test> {
    vec![
        Test::new(
            "labels_ellipsized_squeezed_or_drawn_past_their_clip_are_found_cut",
            cut,
        ),
        Test::new(
            "a_message_shown_in_english_in_a_pseudo_locale_is_found",
            unmarked,
        ),
        Test::new(
            "an_app_s_window_left_in_english_is_found_in_the_pseudo_locale",
            untranslated,
        ),
        Test::new(
            "a_window_that_does_not_settle_in_a_pseudo_locale_is_found",
            never_settled,
        ),
        Test::new(
            "each_drawing_is_closed_as_a_person_closes_it_before_the_next",
            closed_in_turn,
        ),
    ]
}

/// The conforming app's template, the fixture's.
fn template() -> Catalogue {
    translations::read(&app_crate().join("po/atomos-testkit-conforming.pot"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A label of the identifier `identifier` showing `text`.
fn named_label(identifier: &str, text: &str) -> gtk::Label {
    let label = identified::<gtk::Label>("GtkLabel", identifier);
    label.set_label(text);
    label
}

/// A pane of `orientation` whose start child, `child`, is shrunk to
/// `position` pixels, below what it needs: GTK lets a pane do so where its
/// child may shrink.
fn shrunk(
    orientation: gtk::Orientation,
    child: &impl IsA<gtk::Widget>,
    position: i32,
) -> gtk::Paned {
    let paned = gtk::Paned::builder()
        .orientation(orientation)
        .start_child(child)
        .end_child(&gtk::Box::new(gtk::Orientation::Vertical, 0))
        .shrink_start_child(true)
        .resize_start_child(false)
        .position(position)
        .build();
    paned.set_size_request(300, 60);
    paned
}

/// Verifies: R9.8. Technique: partition. Oracle: specification.
pub(crate) fn cut() {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    // Whole, empty and hidden: nothing said.
    content.append(&named_label("whole", "Fits whole"));
    content.append(&named_label("empty", ""));
    let hidden = named_label("hidden", "Hidden and cut beyond any width at all");
    hidden.set_visible(false);
    hidden.set_ellipsize(gtk::pango::EllipsizeMode::End);
    hidden.set_max_width_chars(2);
    content.append(&hidden);
    // Scrolled: its window clips it, and scrolling reaches it.
    let scrolled = gtk::ScrolledWindow::builder()
        .child(&named_label(
            "scrolled",
            "Scrolled beyond the width of its window",
        ))
        .min_content_width(40)
        .max_content_width(40)
        .propagate_natural_width(false)
        .hscrollbar_policy(gtk::PolicyType::Automatic)
        .vscrollbar_policy(gtk::PolicyType::Never)
        .build();
    content.append(&scrolled);
    // Cut, each one way.
    let ellipsized = named_label("ellipsized", "Ellipsized far beyond four characters");
    ellipsized.set_ellipsize(gtk::pango::EllipsizeMode::End);
    ellipsized.set_max_width_chars(4);
    ellipsized.set_halign(gtk::Align::Start);
    content.append(&ellipsized);
    // A pane shrunk below its child gives it the room its text needs and
    // clips it: GTK lays it out ending at the handle, past the pane's start.
    content.append(&shrunk(
        gtk::Orientation::Horizontal,
        &named_label("squeezed", "Squeezed by its pane"),
        10,
    ));
    content.append(&shrunk(
        gtk::Orientation::Vertical,
        &named_label("lowered", "Lowered"),
        5,
    ));
    let window = showing(&content, 400);
    assert_eq!(
        pseudolocale::cut(&window),
        [
            "GtkLabel ellipsized \"Ellipsized far beyond four characters\" is ellipsized",
            "GtkLabel squeezed \"Squeezed by its pane\" is cut by GtkPaned",
            "GtkLabel lowered \"Lowered\" is cut by GtkPaned",
        ]
    );
    window.destroy();
}

/// Verifies: R9.8. Technique: partition. Oracle: specification.
pub(crate) fn unmarked() {
    let template = template();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    // A message of the pseudo-locale, a value and a number: nothing said.
    content.append(&named_label(
        "translated",
        &Pseudolocale::Lengthened.translated("Fits"),
    ));
    content.append(&named_label("value", "readme.txt"));
    content.append(&named_label("number", "12:30"));
    let hidden = named_label("hidden", "Save");
    hidden.set_visible(false);
    content.append(&hidden);
    // The template's messages in English: its access key, its placeholders
    // and its plural as a label shows them.
    content.append(&named_label("save", "Save"));
    content.append(&named_label("copy", "Copy a.txt to b.txt"));
    content.append(&named_label("count", "3 files"));
    let window = showing(&content, 400);
    assert_eq!(
        pseudolocale::unmarked(&window, Pseudolocale::Lengthened, &template),
        [
            "GtkLabel save shows \"Save\" in English: the message \"_Save\" is not looked up in the app's domain",
            "GtkLabel copy shows \"Copy a.txt to b.txt\" in English: the message \"Copy %s to %s\" is not looked up in the app's domain",
            "GtkLabel count shows \"3 files\" in English: the message \"%d files\" is not looked up in the app's domain",
        ]
    );
    window.destroy();
}

/// Verifies: R9.8. Technique: partition. Oracle: specification. In the one
/// pseudo-locale, `en-XA`.
pub(crate) fn untranslated() {
    // A text written past the catalogue: the message in English in the
    // pseudo-locale.
    let made = || showing(&named_label("title", "Fits"), 400).upcast();
    assert_eq!(
        pseudolocale::violations(CONFORMING.domain, &app_crate(), &made),
        [
            "in en-XA, GtkLabel title shows \"Fits\" in English: the message \"Fits\" is not looked up in the app's domain",
        ]
    );
}

/// Verifies: R9.8. Technique: fault-injection. Oracle: specification. In
/// the one pseudo-locale, `en-XA`.
pub(crate) fn never_settled() {
    let made = || showing(&super::status_page(), 400).upcast();
    let undrawn = "the window was not drawn: the window did not settle within 0ns: 0 frames drawn";
    assert_eq!(
        pseudolocale::violations_within(CONFORMING.domain, &app_crate(), &made, Duration::ZERO),
        [format!("in en-XA, {undrawn}")]
    );
}

/// A window of the conforming app showing its one message, `Fits`, in the
/// language bound.
fn fitting() -> adw::ApplicationWindow {
    showing(
        &named_label("title", &translation::text(CONFORMING.domain, "Fits")),
        400,
    )
}

/// Verifies: R9.8. Technique: state-transition. Oracle: specification. The
/// one pseudo-locale, `en-XA`, draws one window, closed before the check
/// returns and so before the conformance's next window is made.
pub(crate) fn closed_in_turn() {
    // An app that holds a device for one window at a time: the drawing is
    // closed by its close request, which ends a turn of the main loop
    // later, before the check returns.
    let open = Rc::new(Cell::new(0));
    let made = || {
        assert_eq!(open.get(), 0, "a drawing made while another was open");
        let window = fitting();
        open.set(open.get() + 1);
        window.connect_close_request({
            let open = Rc::clone(&open);
            move |window| {
                let (window, open) = (window.clone(), Rc::clone(&open));
                glib::idle_add_local_once(move || {
                    window.set_visible(false);
                    open.set(open.get() - 1);
                });
                glib::Propagation::Stop
            }
        });
        window.upcast()
    };
    assert_eq!(
        pseudolocale::violations(CONFORMING.domain, &app_crate(), &made),
        Vec::<String>::new()
    );
    assert_eq!(open.get(), 0);
    // An app that asks the person before it closes, a document with
    // changes: its drawing is destroyed unanswered.
    let asked = Rc::new(Cell::new(0));
    let made = || {
        let window = fitting();
        window.connect_close_request({
            let asked = Rc::clone(&asked);
            move |window| {
                asked.set(asked.get() + 1);
                adw::AlertDialog::new(Some("Save the changes?"), None).present(Some(window));
                glib::Propagation::Stop
            }
        });
        window.upcast()
    };
    assert_eq!(
        pseudolocale::violations(CONFORMING.domain, &app_crate(), &made),
        Vec::<String>::new()
    );
    assert_eq!(asked.get(), 1, "the one drawing asked once");
}
