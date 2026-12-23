// SPDX-License-Identifier: GPL-3.0-or-later

//! The password buffer on a headless display, made a password entry's as
//! the prompt makes it, and driven through the entry as GTK
//! drives it when a person types. The oracle is the module's contract
//! (`atomos_login_client::password_buffer`): the text is kept whole where
//! it is typed and taken away; GTK -- its storage, and every listener of
//! an insertion -- holds a mask of as many characters while the text is
//! hidden, and the text itself only while the entry shows it; no more than
//! [`LONGEST`] bytes are kept, in whole characters.
//!
//! The first two are breakers of the copy the review of block greeter1
//! found: on an entry with GTK's own buffer, `EditableExt::text` hands out
//! the password itself, and every listener of an insertion is told it --
//! each fails there at its first assertion.

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_login_client::password_buffer::{LONGEST, MASK, PasswordBuffer};

fn main() -> ExitCode {
    let tests = vec![
        Test::new("a_hidden_text_is_kept_and_gtk_holds_its_mask", hidden_text),
        Test::new(
            "an_insertion_is_told_to_its_listeners_as_a_mask",
            insertion_told,
        ),
        Test::new(
            "typing_at_a_place_and_taking_away_keep_the_text_whole",
            edited,
        ),
        Test::new("a_text_the_entry_shows_is_held_by_gtk_as_it_is", shown_text),
        Test::new("no_more_than_the_longest_text_is_kept", longest),
        Test::new("a_buffer_made_alone_is_empty_and_hidden", alone),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A password entry with a password buffer made its own.
fn entry() -> (gtk::PasswordEntry, PasswordBuffer) {
    let entry = gtk::PasswordEntry::new();
    let buffer = PasswordBuffer::kept_by(&entry);
    (entry, buffer)
}

/// The text the buffer keeps.
fn kept(buffer: &PasswordBuffer) -> String {
    buffer.with_text(str::to_owned)
}

/// The mask of `characters` characters.
fn mask(characters: usize) -> String {
    MASK.to_string().repeat(characters)
}

/// The text GTK's password entry types into.
fn text_of(entry: &gtk::PasswordEntry) -> gtk::Text {
    entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("a password entry types into a text"))
}

fn hidden_text() {
    // Technique: state-based, through the entry's public interface.
    let (entry, buffer) = entry();
    entry.set_text("hunter2");
    assert_eq!(entry.text(), mask(7), "GTK reads a mask, not the password");
    assert_eq!(kept(&buffer), "hunter2", "the buffer keeps the password");
    assert_eq!(text_of(&entry).text_length(), 7);
    assert!(!buffer.is_shown());
    // A screen empties the entry: nothing is kept after it.
    entry.set_text("");
    assert_eq!(kept(&buffer), "");
    assert_eq!(entry.text(), "");
}

fn insertion_told() {
    // Technique: a listener of the buffer's insertions, as GTK's own text
    // is one. Oracle: no listener is given what was typed.
    let (entry, buffer) = entry();
    let told: Rc<RefCell<Vec<String>>> = Rc::default();
    let recorded = told.clone();
    buffer.connect_closure(
        "inserted-text",
        false,
        glib::closure_local!(move |_: PasswordBuffer, _: u32, chars: String, _: u32| {
            recorded.borrow_mut().push(chars);
        }),
    );
    entry.set_text("hunter2");
    let mut position = 7;
    entry.insert_text("!", &mut position);
    assert_eq!(*told.borrow(), [mask(7), mask(1)]);
    assert_eq!(kept(&buffer), "hunter2!");
}

fn edited() {
    // Technique: equivalence classes of an edit -- at the start, inside,
    // at the end -- over characters of one and of two bytes.
    let (entry, buffer) = entry();
    entry.set_text("p\u{e4}sswort");
    let mut position = 2;
    entry.insert_text("\u{df}", &mut position);
    assert_eq!(kept(&buffer), "p\u{e4}\u{df}sswort");
    assert_eq!(position, 3, "the place moves past what was typed");
    entry.delete_text(0, 2);
    assert_eq!(kept(&buffer), "\u{df}sswort");
    entry.delete_text(5, -1);
    assert_eq!(kept(&buffer), "\u{df}sswo");
    entry.delete_text(1, 1);
    assert_eq!(kept(&buffer), "\u{df}sswo", "nothing between equal places");
    assert_eq!(entry.text(), mask(5));
}

fn shown_text() {
    // Technique: state transition of the entry's visibility, as its peek
    // icon turns it.
    let (entry, buffer) = entry();
    entry.set_text("hunter2");
    let text = text_of(&entry);
    text.set_position(3);
    text.set_visibility(true);
    assert!(buffer.is_shown());
    assert_eq!(entry.text(), "hunter2", "the person shows the password");
    assert_eq!(text.position(), 3, "the place typed at is kept");
    text.set_visibility(false);
    assert!(!buffer.is_shown());
    assert_eq!(entry.text(), mask(7), "hidden again, GTK reads the mask");
    assert_eq!(text.position(), 3);
    assert_eq!(kept(&buffer), "hunter2", "showing changes nothing kept");
    // A buffer made for an entry that shows its text already.
    let shown = gtk::PasswordEntry::new();
    text_of(&shown).set_visibility(true);
    assert!(PasswordBuffer::kept_by(&shown).is_shown());
}

fn longest() {
    // Technique: boundary values -- the bound reached in one-byte steps,
    // and a two-byte character that would end past it.
    let (entry, buffer) = entry();
    let long = format!("a{}", "\u{e4}".repeat(LONGEST));
    entry.set_text(&long);
    let kept = kept(&buffer);
    assert_eq!(kept.len(), LONGEST - 1, "no character is cut");
    assert_eq!(kept.chars().count(), LONGEST / 2);
    assert!(long.starts_with(&kept));
    let mut position = i32::from(text_of(&entry).text_length());
    entry.insert_text("b", &mut position);
    assert_eq!(buffer.with_text(str::len), LONGEST, "one byte was left");
    entry.insert_text("c", &mut position);
    assert_eq!(buffer.with_text(str::len), LONGEST, "and none is now");
}

fn alone() {
    // Technique: the default state of a buffer no entry holds.
    let buffer = PasswordBuffer::default();
    assert!(!buffer.is_shown());
    assert_eq!(buffer.text(), "");
    assert_eq!(buffer.length(), 0);
    buffer.set_shown(true);
    buffer.insert_text(0, "pin");
    assert_eq!(buffer.text(), "pin", "a shown text is GTK's to read");
    assert_eq!(kept(&buffer), "pin");
}
