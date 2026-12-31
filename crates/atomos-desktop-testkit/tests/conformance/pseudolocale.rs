// SPDX-License-Identifier: Apache-2.0

//! The pseudo-locales' checks (R9.8) on planted windows: each says nothing
//! of a window that keeps the rule, and says what breaks one that does not.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{picture, pseudolocale, translations};
use atomos_gettext::{Catalogue, Pseudolocale};
use gtk::glib;

use super::{CONFORMING, app_crate, identified, showing};

/// The pseudo-locales' tests, as the target's harness runs them.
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
            "a_layout_that_keeps_its_children_where_they_were_from_right_to_left_is_found",
            unmirrored,
        ),
        Test::new(
            "an_app_s_window_left_in_english_is_found_in_both_pseudo_locales",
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
    // In the mirrored pseudo-locale a message is marked by its marks, which
    // a lengthened one lacks: the same three are said, and a mirrored
    // message is not.
    content.append(&named_label(
        "mirrored",
        &Pseudolocale::Mirrored.translated("_Save"),
    ));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        pseudolocale::unmarked(&window, Pseudolocale::Mirrored, &template),
        pseudolocale::unmarked(&window, Pseudolocale::Lengthened, &template)
    );
    window.destroy();
}

/// The planted window the mirroring is held on: a row that mirrors, a row
/// kept from left to right on purpose, and a fixed layout, which places
/// its child where it is told in either direction.
fn mirroring_rows() -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.append(&gtk::Label::new(Some("First")));
    row.append(&gtk::Label::new(Some("Second")));
    content.append(&row);
    let kept = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    kept.set_direction(gtk::TextDirection::Ltr);
    kept.append(&gtk::Label::new(Some("1")));
    kept.append(&gtk::Label::new(Some("2")));
    content.append(&kept);
    let fixed = identified::<gtk::Fixed>("GtkFixed", "fixed");
    fixed.put(&named_label("pinned", "Pinned"), 10.0, 0.0);
    content.append(&fixed);
    content
}

/// Verifies: R9.8. Technique: partition. Oracle: specification.
pub(crate) fn unmirrored() {
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    let window = showing(&mirroring_rows(), 400);
    let left_to_right = pseudolocale::placements(&window);
    window.destroy();
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    let content = mirroring_rows();
    let window = showing(&content, 400);
    let right_to_left = pseudolocale::placements(&window);
    let found = pseudolocale::unmirrored(&left_to_right, &right_to_left);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("GtkFixed fixed does not mirror GtkLabel pinned at 10,0 "),
        "{found:?}"
    );
    // Another widget drawn in one of the two is said, in either.
    content.append(&gtk::Label::new(Some("More")));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let more = pseudolocale::placements(&window);
    let alone_in_one = "the drawing from right to left draws other widgets than the one from \
                        left to right: 1 widget(s) are drawn in one of them alone"
        .to_owned();
    assert_eq!(
        pseudolocale::unmirrored(&right_to_left, &more).first(),
        Some(&alone_in_one)
    );
    assert_eq!(
        pseudolocale::unmirrored(&more, &right_to_left).first(),
        Some(&alone_in_one)
    );
    // A drawing is mirrored to itself where nothing is laid out by
    // direction: the same drawing twice.
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    window.destroy();
    let window = showing(&named_label("alone", "Alone"), 400);
    let alone = pseudolocale::placements(&window);
    assert_eq!(
        pseudolocale::unmirrored(&alone, &alone),
        Vec::<String>::new()
    );
    window.destroy();
}

/// Verifies: R9.8. Technique: partition. Oracle: specification.
pub(crate) fn untranslated() {
    // A text written past the catalogue: the message in English in either
    // pseudo-locale.
    let made = || showing(&named_label("title", "Fits"), 400).upcast();
    assert_eq!(
        pseudolocale::violations(CONFORMING.domain, &app_crate(), &made),
        [
            "in en-XA, GtkLabel title shows \"Fits\" in English: the message \"Fits\" is not looked up in the app's domain",
            "in ar-XB, GtkLabel title shows \"Fits\" in English: the message \"Fits\" is not looked up in the app's domain",
        ]
    );
    assert_eq!(
        gtk::Widget::default_direction(),
        gtk::TextDirection::Ltr,
        "the direction set back"
    );
}

/// Verifies: R9.8. Technique: fault-injection. Oracle: specification.
pub(crate) fn never_settled() {
    let made = || showing(&super::status_page(), 400).upcast();
    let undrawn = "the window was not drawn: the window did not settle within 0ns: 0 frames drawn";
    assert_eq!(
        pseudolocale::violations_within(CONFORMING.domain, &app_crate(), &made, Duration::ZERO),
        [
            format!("in en-XA, {undrawn}"),
            format!("in ar-XB, {undrawn}"),
            format!("in ar-XB, {undrawn}"),
        ]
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

/// Verifies: R9.8. Technique: state-transition. Oracle: specification.
pub(crate) fn closed_in_turn() {
    // An app that holds a device for one window at a time: each drawing is
    // closed by its close request, which ends a turn of the main loop
    // later, before the next is made.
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
    assert_eq!(asked.get(), 3, "each of the three drawings asked once");
}
