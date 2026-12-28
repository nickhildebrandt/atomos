// SPDX-License-Identifier: GPL-3.0-or-later

//! Large files (roadmap M12.22): a document of [`LARGE`] characters or
//! more, or with a line of more than [`LONG_LINE`], opens in the large-file
//! mode -- its language set aside, so its syntax and matching brackets not
//! highlighted, the map hidden, a banner saying why, whose button
//! highlights it anyway --; a chosen language leaves the mode, a language
//! remembered is kept through it; a read that finds the text smaller
//! leaves the mode; standard input is weighed as a file is; and a file of
//! more than [`LARGEST`] bytes is refused before it is read, its size
//! named; and a read (measurement 0418, the desktop's rule R12.6) goes
//! before any view's layout, shows its text once it has ended, moved in in
//! steps between which the window is drawn, stops a person's edits
//! meanwhile, and leaves the text held before where it fails or is
//! cancelled.
//!
//! The technique is boundary value analysis: each threshold is met just
//! below, at and just above it. The oracle is the policy as the constants
//! state it, chosen by measurement 0202
//! (`docs/measurements/0202-the-text-editor-s-large-file-thresholds.md`).
//!
//! The measurement itself is an ignored test,
//! `the_large_file_thresholds_are_measured`: `ATOMOS_MEASURE_0202` names
//! its cases, comma-separated, each `<kind>:<length>` -- `prose:<MiB>`,
//! `source:<MiB>`, `line:<characters>` or `plainline:<characters>` -- and each case prints one line
//! beginning `0202`. One case a process keeps the resident memory of one
//! case apart from another's.

use std::cell::{Cell, RefCell};
use std::io::Write as _;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{completed, until_undrained, waited};
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::{Document, LARGE, LARGEST, LONG_LINE, LargeFileMode, refusal};
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::page::Page;
use atomos_text_editor::settings::keys;
use atomos_text_editor::source_map::SourceMap;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::{Language, LanguageId};
use sourceview5::prelude::*;

use super::{
    Counted, drained, fresh_settings, half_read, of_type, said, session, text_of, until, window,
    windows,
};

/// The tests of this part.
pub(super) fn large_file_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_document_one_character_below_the_large_size_is_highlighted",
            below_large,
        ),
        Test::new(
            "a_document_of_the_large_size_opens_in_the_large_file_mode_and_says_why",
            at_large,
        ),
        Test::new(
            "a_document_one_character_above_the_large_size_opens_in_the_large_file_mode",
            above_large,
        ),
        Test::new(
            "a_line_of_the_long_line_length_or_shorter_is_highlighted",
            long_line_kept,
        ),
        Test::new(
            "a_line_one_character_longer_than_the_long_line_length_turns_highlighting_off",
            long_line_over,
        ),
        Test::new(
            "the_banner_s_button_highlights_a_large_document_anyway",
            anyway,
        ),
        Test::new("a_chosen_language_leaves_the_large_file_mode", chosen),
        Test::new(
            "a_remembered_language_is_kept_through_the_large_file_mode",
            remembered,
        ),
        Test::new(
            "a_document_read_again_smaller_leaves_the_large_file_mode",
            shrunk,
        ),
        Test::new(
            "standard_input_is_weighed_as_a_file_is",
            weighed_standard_input,
        ),
        Test::new(
            "a_file_larger_than_the_largest_is_refused_before_it_is_read",
            refused_above_the_largest,
        ),
        Test::new(
            "a_file_is_read_before_its_view_lays_out_what_was_read",
            read_before_the_layout,
        ),
        Test::new(
            "a_read_moves_its_text_in_steps_between_which_the_window_is_drawn",
            moved_between_frames,
        ),
        Test::new(
            "a_read_moves_a_line_end_of_two_characters_whole_at_a_step_s_end",
            line_end_moved_whole,
        ),
        Test::new(
            "a_read_shows_its_text_once_it_has_ended_and_stops_a_person_s_edits_meanwhile",
            shown_once_read,
        ),
        Test::new(
            "a_read_that_fails_or_is_cancelled_leaves_the_text_held_before",
            kept_when_not_read,
        ),
        Test::ignored(
            "the_large_file_thresholds_are_measured",
            "a measurement: run it with --ignored when the large-file thresholds are measured again (measurement 0202), on a build VM",
            measured,
        ),
        Test::ignored(
            "the_opening_of_a_large_document_is_measured",
            "a measurement: run it with --ignored when a large document's opening is measured again (measurement 0418), on a build VM",
            opening_measured,
        ),
    ]
}

/// A scratch directory under Cargo's temporary directory of the target
/// (§5d rule 31): the large files the tests write are not put in the
/// system's, a RAM disk on the build machines.
fn large_scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// C of exactly `characters` characters in lines of 64, its last character
/// no line end, which the loader would take away.
fn c_text(characters: usize) -> Vec<u8> {
    let line = b"int value = 42; /* one line of C, sixty-four characters long */\n";
    let mut text = Vec::with_capacity(characters + line.len());
    while text.len() < characters {
        text.extend_from_slice(line);
    }
    text.truncate(characters);
    if text.last() == Some(&b'\n') {
        text.pop();
        text.push(b';');
    }
    text
}

/// C whose one long line has exactly `characters` characters, between
/// short lines and an empty one.
fn c_with_line(characters: usize) -> Vec<u8> {
    let mut text = b"int first;\n\n".to_vec();
    text.extend(std::iter::repeat_n(b'x', characters));
    text.extend_from_slice(b"\nint last;\n");
    text
}

/// The page's banner of the large-file mode, where it was made.
fn large_file_banner(page: &Page) -> Option<adw::Banner> {
    let button = translated(messages::HIGHLIGHT_ANYWAY.message());
    of_type::<adw::Banner>(page)
        .into_iter()
        .find(|banner| banner.button_label().as_deref() == Some(button.as_str()))
}

/// What the page's banner of the large-file mode says, where it is
/// revealed.
fn banner_said(page: &Page) -> Option<String> {
    large_file_banner(page)
        .filter(adw::Banner::is_revealed)
        .map(|banner| banner.title().to_string())
}

/// The page's overview map.
fn map_of(page: &Page) -> SourceMap {
    of_type::<SourceMap>(page)
        .pop()
        .unwrap_or_else(|| panic!("the page has no map"))
}

/// Asserts that `page` shows its document as an ordinary one: its syntax
/// and matching brackets highlighted, the map as the preferences say, no
/// banner.
fn ordinary(page: &Page) {
    let document = page.document();
    assert_eq!(document.large_file_mode(), None);
    assert!(!document.property::<bool>("large-file"));
    assert!(document.language().is_some(), "no language was guessed");
    assert!(document.is_highlight_syntax());
    assert!(document.is_highlight_matching_brackets());
    assert!(map_of(page).is_visible());
    assert_eq!(banner_said(page), None);
}

/// Asserts that `page` shows its document in the large-file mode `mode`:
/// its language set aside -- no context engine analyses it --, its syntax
/// and matching brackets not highlighted, the map hidden though the
/// preferences show it, and the banner saying why.
fn in_mode(page: &Page, mode: LargeFileMode) {
    let document = page.document();
    assert_eq!(document.large_file_mode(), Some(mode));
    assert!(document.property::<bool>("large-file"));
    assert!(
        document.language().is_none(),
        "the language was not set aside"
    );
    assert!(!document.is_highlight_syntax());
    assert!(!document.is_highlight_matching_brackets());
    assert!(!map_of(page).is_visible());
    let reason = match mode {
        LargeFileMode::Large => messages::LARGE_DOCUMENT,
        LargeFileMode::LongLine => messages::LONG_LINES,
    };
    assert_eq!(banner_said(page), Some(translated(reason)));
}

/// A new window whose pages show the map, the preference the large-file
/// mode overrides.
fn mapped_window() -> Window {
    fresh_settings();
    session()
        .settings()
        .set_boolean(keys::SHOW_MAP, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window()
}

/// The page of `contents` written to `name` in `scratch`, opened in
/// `window` as a person opens a file, and read: as the read ends, before
/// the views' background layout of the text, which no test here waits for
/// -- for a text of the large size it runs past a drain's bound with three
/// busy threads a processor (measurement 0476).
fn opened_large(window: &Window, scratch: &Path, name: &str, contents: &[u8]) -> Page {
    let path = scratch.join(name);
    std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    windows().open(window, &file, None);
    let read = || {
        window.visible_page().filter(|page| {
            let document = page.document();
            document.file().is_some_and(|shown| shown.equal(&file))
                && !document.busy()
                && document.char_count() > 0
        })
    };
    until_undrained("the document read", || read().is_some());
    read().unwrap_or_else(|| panic!("the page read is gone"))
}

/// Ends a test: the window closed and the preferences fresh.
fn closed_with_fresh_preferences(window: &Window) {
    closing(window);
    drained();
}

/// Closes `window`, its documents unmodified, and makes the preferences
/// fresh.
fn closing(window: &Window) {
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
    fresh_settings();
}

/// Ends a test of a text of the large size, `window` handed over and no
/// page of it held: GTK disposes a destroyed window at its last reference,
/// and until then its views go on laying out, and a highlighted document's
/// context engine analysing, the text -- seconds that the end's drain would
/// wait for. Neither the window nor a document of it outlives the end.
fn closed_large(window: Window) {
    let gone = window.downgrade();
    let documents: Vec<_> = window
        .pages()
        .iter()
        .map(|page| page.document().downgrade())
        .collect();
    closing(&window);
    drop(window);
    drained();
    assert!(gone.upgrade().is_none(), "the window outlived its end");
    assert!(
        documents
            .iter()
            .all(|document| document.upgrade().is_none()),
        "a document outlived its window"
    );
}

/// Requirement: a document below [`LARGE`] characters is highlighted as
/// any (M12.22). Technique: boundary value analysis, the value just below
/// the threshold. Oracle: the policy of [`LARGE`] (measurement 0202).
fn below_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE - 1).unwrap_or(usize::MAX);
    {
        let page = opened_large(&window, scratch.path(), "below.c", &c_text(length));
        assert_eq!(
            u64::try_from(page.document().char_count()).ok(),
            Some(LARGE - 1)
        );
        ordinary(&page);
    }
    closed_large(window);
}

/// Requirement: a document of [`LARGE`] characters opens in the large-file
/// mode and says so in a banner (M12.22). Technique: boundary value
/// analysis, the threshold itself. Oracle: the policy of [`LARGE`]
/// (measurement 0202).
fn at_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE).unwrap_or(usize::MAX);
    {
        let page = opened_large(&window, scratch.path(), "at.c", &c_text(length));
        assert_eq!(
            u64::try_from(page.document().char_count()).ok(),
            Some(LARGE)
        );
        in_mode(&page, LargeFileMode::Large);
    }
    closed_large(window);
}

/// Requirement: a document above [`LARGE`] characters opens in the
/// large-file mode (M12.22). Technique: boundary value analysis, the value
/// just above the threshold. Oracle: the policy of [`LARGE`] (measurement
/// 0202).
fn above_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE + 1).unwrap_or(usize::MAX);
    {
        let page = opened_large(&window, scratch.path(), "above.c", &c_text(length));
        in_mode(&page, LargeFileMode::Large);
    }
    closed_large(window);
}

/// Requirement: a document whose longest line has [`LONG_LINE`]
/// characters or fewer is highlighted (M12.22). Technique: boundary value
/// analysis, the values just below and at the threshold. Oracle: the
/// policy of [`LONG_LINE`] (measurement 0202).
fn long_line_kept() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX);
    for (name, characters) in [("below.c", length - 1), ("at.c", length)] {
        let page = opened_large(&window, scratch.path(), name, &c_with_line(characters));
        ordinary(&page);
    }
    closed_with_fresh_preferences(&window);
}

/// Requirement: a document with a line of more than [`LONG_LINE`]
/// characters opens in the large-file mode, whichever line it is (M12.22).
/// Technique: boundary value analysis, the value just above the
/// threshold. Oracle: the policy of [`LONG_LINE`] (measurement 0202).
fn long_line_over() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let page = opened_large(&window, scratch.path(), "above.c", &c_with_line(length));
    in_mode(&page, LargeFileMode::LongLine);
    closed_with_fresh_preferences(&window);
}

/// Requirement: the banner's button leaves the large-file mode, the person
/// accepting its cost: the syntax and brackets highlighted, the map as the
/// preferences say, the banner gone (M12.22). Technique: state
/// transition, from the mode out by the one way a person has. Oracle: the
/// policy as the document's `leave_large_file_mode` states it.
fn anyway() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let page = opened_large(&window, scratch.path(), "long.c", &c_with_line(length));
    in_mode(&page, LargeFileMode::LongLine);
    large_file_banner(&page)
        .unwrap_or_else(|| panic!("no banner"))
        .emit_by_name::<()>("button-clicked", &[]);
    drained();
    ordinary(&page);
    closed_with_fresh_preferences(&window);
}

/// Requirement: a language a person chooses on a document in the
/// large-file mode is set and leaves the mode: the person asks for the
/// language and its cost, as the banner's button asks (M12.22).
/// Technique: state transition, the second way out of the mode. Oracle:
/// the policy as the document's `choose_language` states it.
fn chosen() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let page = opened_large(&window, scratch.path(), "long.c", &c_with_line(length));
    let document = page.document();
    let python = sourceview5::LanguageManager::default()
        .language("python3")
        .unwrap_or_else(|| panic!("GtkSourceView knows no Python"));
    in_mode(&page, LargeFileMode::LongLine);
    document.choose_language(Some(&python));
    drained();
    assert_eq!(
        document
            .language()
            .map(|language| language.id().to_string())
            .as_deref(),
        Some("python3")
    );
    ordinary(&page);
    closed_with_fresh_preferences(&window);
}

/// Requirement: the language a person chose before, which the session
/// restores, is set aside by the large-file mode and not lost: the session
/// still remembers it, and it is set again as the mode is left (M12.22).
/// Technique: state transition through the mode and out, the remembered
/// language followed. Oracle: the session's language choice, as
/// `Document::language_choice` answers it.
fn remembered() {
    let scratch = large_scratch();
    let window = mapped_window();
    let path = scratch.path().join("long.c");
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    std::fs::write(&path, c_with_line(length)).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let python: LanguageId = "python3"
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let syntax = Language::Id(python.clone());
    completed("the read", {
        let document = document.clone();
        async move {
            document
                .load(super::pages::consented(&document), Some(&syntax))
                .await
        }
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    in_mode(&page, LargeFileMode::LongLine);
    assert_eq!(
        document.language_choice(),
        Some(Language::Id(python.clone()))
    );
    document.leave_large_file_mode();
    drained();
    ordinary(&page);
    assert_eq!(document.language_choice(), Some(Language::Id(python)));
    closed_with_fresh_preferences(&window);
}

/// Requirement: a document read again from a file that became small leaves
/// the large-file mode, and one that became large enters it (M12.22).
/// Technique: state transition, both ways through a read. Oracle: the
/// policy of [`LONG_LINE`], weighed at every read (measurement 0202).
fn shrunk() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let page = opened_large(&window, scratch.path(), "long.c", &c_with_line(length));
    in_mode(&page, LargeFileMode::LongLine);
    let path = scratch.path().join("long.c");
    std::fs::write(&path, c_with_line(10)).unwrap_or_else(|error| panic!("{}", said(&error)));
    read_again_from_its_file(&page);
    ordinary(&page);
    std::fs::write(&path, c_with_line(length)).unwrap_or_else(|error| panic!("{}", said(&error)));
    read_again_from_its_file(&page);
    in_mode(&page, LargeFileMode::LongLine);
    closed_with_fresh_preferences(&window);
}

/// Reads `page`'s document again from its file, and waits until it is.
fn read_again_from_its_file(page: &Page) {
    let document = page.document();
    let consent = Consent::unchanged(&document)
        .unwrap_or_else(|| panic!("the document read again holds changes"));
    completed("the read again", async move {
        document.reload(consent, None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Requirement: standard input is weighed as a file is: a line of more
/// than [`LONG_LINE`] characters read from a stream opens in the
/// large-file mode (M12.22). Technique: equivalence partitioning, the
/// stream's partition of the ways text is read, at a value above the
/// threshold. Oracle: the policy of [`LONG_LINE`] (measurement 0202).
fn weighed_standard_input() {
    let scratch = large_scratch();
    let window = mapped_window();
    let document = Document::new(&scratch.path().join("drafts"));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let mut text = b"#!/bin/sh\n".to_vec();
    text.extend(std::iter::repeat_n(b'x', length));
    let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_owned(text));
    completed("the stream read", {
        let document = document.clone();
        async move { document.load_stream(stream.upcast_ref()).await }
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    in_mode(&page, LargeFileMode::LongLine);
    // The language set aside still names the draft's suggested file.
    let suggested = document.suggested_name();
    assert_eq!(
        Path::new(&suggested).extension(),
        Some(std::ffi::OsStr::new("sh")),
        "{suggested}"
    );
    closed_with_fresh_preferences(&window);
}

/// Whether `widget` is within a revealer that reveals it.
fn revealed(widget: &impl IsA<gtk::Widget>) -> bool {
    widget
        .ancestor(gtk::Revealer::static_type())
        .and_downcast::<gtk::Revealer>()
        .is_some_and(|revealer| revealer.reveals_child())
}

/// Requirement: a file of more than [`LARGEST`] bytes is refused before it
/// is read, with an error naming its size and the largest, which the
/// page's info bar says; one of [`LARGEST`] bytes or fewer is not refused
/// (M12.22). Technique: boundary value analysis -- just above through a
/// sparse file of that size, which takes no disk, and at and just below on
/// the refusal itself, for reading a gibibyte to show it is read would
/// cost a gibibyte. Oracle: the policy of [`LARGEST`] (measurement 0202)
/// and GLib's way of writing a size, `g_format_size`.
fn refused_above_the_largest() {
    assert!(refusal(LARGEST - 1).is_none());
    assert!(refusal(LARGEST).is_none());
    let scratch = large_scratch();
    let path = scratch.path().join("huge.txt");
    std::fs::File::create(&path)
        .and_then(|file| file.set_len(LARGEST + 1))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let read = completed("the refusal", {
        let document = document.clone();
        async move {
            document
                .load(super::pages::consented(&document), None)
                .await
                .map(|_| ())
        }
    });
    let Err(error) = read else {
        panic!("a file above the largest was read");
    };
    assert!(error.matches(sourceview5::FileLoaderError::TooBig));
    let told = messages::filled(
        messages::FILE_TOO_LARGE,
        &[&glib::format_size(LARGEST + 1), &glib::format_size(LARGEST)],
    );
    assert_eq!(error.message(), told);
    assert_eq!(document.char_count(), 0);
    assert!(document.read_failed());
    assert!(
        of_type::<gtk::Label>(&page)
            .iter()
            .any(|label| label.label() == told && revealed(label)),
        "the info bar does not say the refusal"
    );
    closed_with_fresh_preferences(&window);
}

/// Verifies: R12.6. Technique: fault-injection. Oracle: invariant.
///
/// A document is read before any view lays out its lines: at
/// `G_PRIORITY_LOW` a page took 4.5 s to read 10 MiB (measurement 0418).
/// The fault injected is a background layout that never ends: an idle of
/// `GtkTextView`'s validation priority, always ready, beside a read into a
/// page -- by GtkSourceView's loader, and again in an encoding named. A
/// read dispatched after it, at a greater number, is never dispatched, not
/// even its first step; one dispatched before it reads whole, the stand-in
/// running where no step is ready. The stand-in is seen to run before the
/// reads begin: whether it runs among a read's steps is the thread's timing.
/// The invariant: each read ends within an answer's bound, whole.
fn read_before_the_layout() {
    let scratch = large_scratch();
    let window = window();
    // Eight of the loader's steps of 8 KiB, the stand-in between them.
    let length = 8 * 8 * 1024;
    let path = scratch.path().join("read.c");
    std::fs::write(&path, c_text(length)).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let laid_out = Rc::new(Cell::new(0_u32));
    let layout = glib::idle_add_local_full(
        glib::Priority::from(gtk::TEXT_VIEW_PRIORITY_VALIDATE.cast_signed()),
        {
            let laid_out = Rc::clone(&laid_out);
            move || {
                laid_out.set(laid_out.get() + 1);
                glib::ControlFlow::Continue
            }
        },
    );
    // Nothing is settled while the stand-in runs: it is always ready.
    until_undrained("the stand-in of the layout running", || laid_out.get() > 0);
    for charset in [None, Some("UTF-8")] {
        let done = Rc::new(Cell::new(false));
        glib::spawn_future_local({
            let document = document.clone();
            let done = Rc::clone(&done);
            async move {
                match charset {
                    None => {
                        document
                            .load(super::pages::consented(&document), None)
                            .await
                    }
                    Some(charset) => {
                        document
                            .reload(super::pages::consented(&document), Some(charset))
                            .await
                    }
                }
                .unwrap_or_else(|error| panic!("{}", said(&error)));
                done.set(true);
            }
        });
        until_undrained("the read beside a layout that never ends", || done.get());
        assert_eq!(usize::try_from(document.char_count()).ok(), Some(length));
    }
    layout.remove();
    drained();
    closed_with_fresh_preferences(&window);
}

/// Verifies: R12.6. Technique: state-transition. Oracle: invariant.
///
/// A read moves its text into the document in steps, the window drawn
/// between them: a stand-in of a frame, at the frames' priority, queued as
/// each step writes, has run before the next step writes. A text of six
/// steps, 1.5 Mi characters, read by GtkSourceView's loader and in an
/// encoding named; the read in an encoding named wrote its whole text in
/// one step before the review of block largefilewindow.
fn moved_between_frames() {
    let scratch = large_scratch();
    let window = window();
    let length = 3 * 512 * 1024;
    let path = scratch.path().join("moved.c");
    std::fs::write(&path, c_text(length)).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let steps = Rc::new(Cell::new(0_u32));
    let drawn = Rc::new(Cell::new(true));
    let early = Rc::new(Cell::new(0_u32));
    let handler = document.connect_insert_text({
        let (steps, drawn, early) = (Rc::clone(&steps), Rc::clone(&drawn), Rc::clone(&early));
        move |_, _, _| {
            if !drawn.get() {
                early.set(early.get() + 1);
            }
            drawn.set(false);
            steps.set(steps.get() + 1);
            let drawn = Rc::clone(&drawn);
            glib::idle_add_local_full(
                glib::Priority::from(gtk::gdk::PRIORITY_REDRAW.cast_signed()),
                move || {
                    drawn.set(true);
                    glib::ControlFlow::Break
                },
            );
        }
    });
    for charset in [None, Some("UTF-8")] {
        steps.set(0);
        let done = Rc::new(Cell::new(false));
        glib::spawn_future_local({
            let document = document.clone();
            let done = Rc::clone(&done);
            async move {
                match charset {
                    None => {
                        document
                            .load(super::pages::consented(&document), None)
                            .await
                    }
                    Some(charset) => {
                        document
                            .reload(super::pages::consented(&document), Some(charset))
                            .await
                    }
                }
                .unwrap_or_else(|error| panic!("{}", said(&error)));
                done.set(true);
            }
        });
        until("the read", || done.get());
        assert_eq!(usize::try_from(document.char_count()).ok(), Some(length));
        assert!(
            steps.get() >= 2,
            "the read in {charset:?} wrote its text in {} step",
            steps.get()
        );
    }
    document.disconnect(handler);
    assert_eq!(early.get(), 0, "a step wrote before the window was drawn");
    closed_with_fresh_preferences(&window);
}

/// Verifies: R12.6. Technique: boundary value analysis, a line end of two
/// characters across a step's end. Oracle: specification (a step ends
/// with no half of a line end) and the lines counted by hand.
///
/// A text whose `\r\n` would part at the end of a read's first step, of
/// 256 Ki characters: its `\r` is the step's last character, its `\n` the
/// next one's first. Each read moves the line end whole, so the document
/// holds the lines of the file, none more -- read by GtkSourceView's
/// loader and in an encoding named.
fn line_end_moved_whole() {
    const STEP: usize = 256 * 1024;
    const LINES: usize = 4100;
    let scratch = large_scratch();
    let window = window();
    // One character, then lines of 64 with their line end: the 4096th
    // line's `\r` is the text's character STEP - 1.
    let mut text = String::from("y");
    for _ in 0..LINES {
        text.push_str(&"z".repeat(62));
        text.push_str("\r\n");
    }
    text.push_str("end");
    assert_eq!(text.as_bytes()[STEP - 1..=STEP], *b"\r\n");
    let path = scratch.path().join("crlf.txt");
    std::fs::write(&path, &text).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let halves = Rc::new(Cell::new(0_u32));
    let handler = document.connect_insert_text({
        let halves = Rc::clone(&halves);
        move |_, _, step| {
            if step.ends_with('\r') {
                halves.set(halves.get() + 1);
            }
        }
    });
    for charset in [None, Some("UTF-8")] {
        let done = Rc::new(Cell::new(false));
        glib::spawn_future_local({
            let document = document.clone();
            let done = Rc::clone(&done);
            async move {
                match charset {
                    None => {
                        document
                            .load(super::pages::consented(&document), None)
                            .await
                    }
                    Some(charset) => {
                        document
                            .reload(super::pages::consented(&document), Some(charset))
                            .await
                    }
                }
                .unwrap_or_else(|error| panic!("{}", said(&error)));
                done.set(true);
            }
        });
        until("the read", || done.get());
        assert_eq!(halves.get(), 0, "a step in {charset:?} ended with a `\\r`");
        assert_eq!(
            usize::try_from(document.line_count()).ok(),
            Some(LINES + 1),
            "the lines read in {charset:?}"
        );
        assert_eq!(text_of(&document), text, "the text read in {charset:?}");
    }
    document.disconnect(handler);
    closed_with_fresh_preferences(&window);
}

/// Verifies: R12.6. Technique: state-transition. Oracle: specification.
///
/// A read shows its text once it has ended: half read, the page holds the
/// text it held before, and a person's edit meanwhile is stopped, an undo
/// and a redo too -- the read's end replaces the text, which would lose
/// it; ended, the page holds the text read alone. Before the read, the
/// redo goes in.
fn shown_once_read() {
    let window = window();
    let document = super::page(&window).document();
    document.set_text("held before");
    document.begin_user_action();
    document.insert_at_cursor(", undoable");
    document.end_user_action();
    let edited = text_of(&document);
    document.undo();
    document.redo();
    assert_eq!(text_of(&document), edited, "a redo with nothing read");
    document.undo();
    document.set_modified(false);
    let held = text_of(&document);
    assert_ne!(held, edited, "the edit undone, to be redone");
    let writer = half_read(&document);
    document.redo();
    assert_eq!(
        text_of(&document),
        held,
        "a redo went in while the text was read"
    );
    document.undo();
    assert_eq!(
        text_of(&document),
        held,
        "an undo went in while the text was read"
    );
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    assert_eq!(
        text_of(&document),
        held,
        "a person's edit went in while the text was read"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    let read = "half\n".repeat(4096);
    assert_eq!(text_of(&document), read.trim_end_matches('\n'));
    document.set_modified(false);
    closed_with_fresh_preferences(&window);
}

/// A stream's reader that gives `left` bytes of text and then fails.
struct Breaking {
    /// The bytes it gives yet.
    left: usize,
}

impl std::io::Read for Breaking {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("the stream broke"));
        }
        let given = buffer.len().min(self.left);
        buffer.iter_mut().take(given).for_each(|byte| *byte = b'a');
        self.left -= given;
        Ok(given)
    }
}

/// Verifies: R12.6. Technique: fault-injection. Oracle: specification.
///
/// A read that fails, or is cancelled, leaves the text the page held
/// before, unmodified: the faults injected are a stream that breaks after
/// three of the loader's steps, and a read whose future is dropped half
/// read, which cancels GtkSourceView's loader. The document then stays
/// busy, as every read's whose future is dropped: no part of the program
/// drops one, and the window is closed.
fn kept_when_not_read() {
    let window = window();
    let document = super::page(&window).document();
    document.set_text("held before");
    document.set_modified(false);
    let failed = Rc::new(Cell::new(None));
    glib::spawn_future_local({
        let document = document.clone();
        let failed = Rc::clone(&failed);
        async move {
            let stream = gio::ReadInputStream::new(Breaking { left: 3 * 8 * 1024 });
            failed.set(Some(
                document
                    .load_stream(&stream.upcast::<gio::InputStream>())
                    .await
                    .is_err(),
            ));
        }
    });
    until("the broken read", || failed.get().is_some());
    assert_eq!(failed.get(), Some(true), "a broken stream was read");
    assert_eq!(
        text_of(&document),
        "held before",
        "a failed read left its part"
    );
    assert!(!document.is_modified());
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .write_all("half\n".repeat(4096).as_bytes())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let reads = Arc::new(AtomicU32::new(0));
    let counted = Counted {
        reader,
        reads: Arc::clone(&reads),
    };
    let reading = glib::spawn_future_local({
        let document = document.clone();
        async move {
            let stream = gio::ReadInputStream::new(counted).upcast::<gio::InputStream>();
            let _ = document.load_stream(&stream).await;
        }
    });
    until("the half read", || reads.load(Ordering::SeqCst) >= 2);
    reading.abort();
    drop(writer);
    drained();
    assert_eq!(
        text_of(&document),
        "held before",
        "a cancelled read left its part"
    );
    assert!(!document.is_modified());
    closed_with_fresh_preferences(&window);
}

// The measurement 0202.

/// A mebibyte.
const MEBIBYTE: usize = 1024 * 1024;

/// For how many of the display's refreshes the frames that follow an
/// action are watched: a second at the headless display's 60 Hz.
const WATCHED: u32 = 60;

/// How long one step of a measurement may take before the case fails: the
/// harness's bound of a whole run, which ends it anyway.
const STEP: Timeout = Timeout::Scenario;

/// The words prose is made of.
const WORDS: [&str; 16] = [
    "the", "document", "is", "read", "from", "its", "file", "and", "shown", "in", "a", "view",
    "where", "person", "writes", "lines",
];

/// One case of the measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// Prose of lines of about 80 characters, of so many mebibytes.
    Prose(usize),
    /// C source of so many mebibytes, highlighted.
    Source(usize),
    /// A single line of C of so many characters.
    Line(usize),
    /// The same line in a file of no language.
    PlainLine(usize),
}

impl Case {
    /// The case `written` names: `prose:<MiB>`, `source:<MiB>`,
    /// `line:<characters>`, `plainline:<characters>`.
    fn read(written: &str) -> Self {
        let (kind, length) = written
            .split_once(':')
            .unwrap_or_else(|| panic!("{written}: no <kind>:<length>"));
        let length: usize = length
            .parse()
            .unwrap_or_else(|error| panic!("{written}: {}", said(&error)));
        match kind {
            "prose" => Self::Prose(length),
            "source" => Self::Source(length),
            "line" => Self::Line(length),
            "plainline" => Self::PlainLine(length),
            _ => panic!("{written}: no kind {kind}"),
        }
    }

    /// The file's name, whose suffix GtkSourceView guesses the language by.
    const fn file_name(self) -> &'static str {
        match self {
            Self::Prose(_) | Self::PlainLine(_) => "prose.txt",
            Self::Source(_) | Self::Line(_) => "source.c",
        }
    }

    /// The case's text.
    fn text(self) -> Vec<u8> {
        match self {
            Self::Prose(mebibytes) => prose(mebibytes * MEBIBYTE),
            Self::Source(mebibytes) => source(mebibytes * MEBIBYTE),
            Self::Line(characters) | Self::PlainLine(characters) => line(characters),
        }
    }
}

/// Prose of `length` bytes: lines of words of about 80 characters, the
/// words picked by a fixed linear congruential sequence.
fn prose(length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length + 100);
    let mut state: u32 = 1;
    let mut column = 0;
    while text.len() < length {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let word = WORDS[usize::try_from(state >> 16).unwrap_or(0) % WORDS.len()];
        if column > 0 && column + word.len() + 1 > 80 {
            text.push(b'\n');
            column = 0;
        } else if column > 0 {
            text.push(b' ');
            column += 1;
        }
        text.extend_from_slice(word.as_bytes());
        column += word.len();
    }
    text.truncate(length);
    text
}

/// C source of `length` bytes: functions with a comment, a condition, a
/// string and numbers, each numbered.
fn source(length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length + 400);
    let mut number = 0_u64;
    while text.len() < length {
        number += 1;
        text.extend_from_slice(
            format!(
                "/* Function {number} returns twice its argument where the name is given. */\n\
                 static int function_{number}(int value, const char *name)\n\
                 {{\n\
                 \x20   if (value > 10 && name[0] != '\\0') {{\n\
                 \x20       return value * 2 + 0x1f; // doubled\n\
                 \x20   }}\n\
                 \x20   printf(\"%s: %d\\n\", name, value);\n\
                 \x20   return value;\n\
                 }}\n\n"
            )
            .as_bytes(),
        );
    }
    text.truncate(length);
    text
}

/// A single line of C of `characters` characters, without a line end.
fn line(characters: usize) -> Vec<u8> {
    let piece = b"value = other + 42 * (name[0] != '\\0'); /* step */ ";
    let mut text = Vec::with_capacity(characters + piece.len());
    while text.len() < characters {
        text.extend_from_slice(piece);
    }
    text.truncate(characters);
    text
}

/// The process's resident memory in KiB, from `/proc/self/status`.
fn resident() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or_else(|| panic!("no VmRSS in /proc/self/status"))
}

/// Milliseconds, to a hundredth.
fn milliseconds(duration: Duration) -> String {
    format!("{:.2}", duration.as_secs_f64() * 1000.0)
}

/// Runs the main loop until `done`, within [`STEP`], and dispatches
/// nothing after: what is pending then is [`idle_after`]'s to measure.
#[track_caller]
fn within_step(what: &str, done: impl Fn() -> bool) {
    if let Err(missed) = waited(STEP, done) {
        panic!("{what} {}", said(&missed));
    }
}

/// Runs the main loop until nothing is pending, within [`STEP`]: how long
/// that took, and the longest one iteration of the loop took -- the
/// longest a frame or a key pressed waited meanwhile.
fn idle_after(what: &str) -> (Duration, Duration) {
    let began = Instant::now();
    let within = atomos_testkit::own_time::Within::new(STEP.duration());
    let context = glib::MainContext::default();
    let mut longest = Duration::ZERO;
    loop {
        let start = Instant::now();
        let dispatched = context.iteration(false);
        longest = longest.max(start.elapsed());
        if !dispatched {
            return (began.elapsed(), longest);
        }
        assert!(!within.passed(), "{what} took longer than {STEP:?}'s bound");
    }
}

/// The frames drawn after an action: when the first ended, counted from the
/// action's start, how long the first took, and how long the longest took.
#[derive(Debug, Clone, Copy)]
struct Frames {
    /// From the action's start to the end of the first frame after it.
    latency: Duration,
    /// The first frame's work, from GDK's before-paint to its after-paint:
    /// update, layout and paint on the CPU.
    first: Duration,
    /// The longest frame of those within [`WATCHED`] refreshes of the
    /// action.
    longest: Duration,
    /// How many frames were drawn within [`WATCHED`] refreshes.
    count: usize,
}

impl Frames {
    /// The frames written as `latency/first/longest/count`.
    fn said(self) -> String {
        format!(
            "{}/{}/{}/{}",
            milliseconds(self.latency),
            milliseconds(self.first),
            milliseconds(self.longest),
            self.count
        )
    }
}

/// The frames `window` draws after `action`, watched for [`WATCHED`]
/// refreshes of its display and until one was drawn.
fn frames_after(window: &Window, action: impl FnOnce()) -> Frames {
    let clock = window
        .frame_clock()
        .unwrap_or_else(|| panic!("the window has no frame clock"));
    let began: Rc<Cell<Option<Instant>>> = Rc::default();
    let painted: Rc<RefCell<Vec<(Instant, Duration)>>> = Rc::default();
    let before = clock.connect_before_paint({
        let began = Rc::clone(&began);
        move |_| began.set(Some(Instant::now()))
    });
    let after = clock.connect_after_paint({
        let began = Rc::clone(&began);
        let painted = Rc::clone(&painted);
        move |_| {
            if let Some(start) = began.take() {
                painted.borrow_mut().push((start, start.elapsed()));
            }
        }
    });
    // GDK's refresh interval, in microseconds.
    let (refresh, _) = clock.refresh_info(0);
    let watched = Duration::from_micros(u64::try_from(refresh).unwrap_or(0)) * WATCHED;
    let start = Instant::now();
    // The watch's end, a timer of the loop's own: its dispatch wakes the
    // wait, as a frame's does.
    let watched_out = Rc::new(Cell::new(false));
    glib::timeout_add_local_once(watched, {
        let watched_out = Rc::clone(&watched_out);
        move || watched_out.set(true)
    });
    action();
    window.queue_draw();
    within_step("a frame", || {
        watched_out.get() && !painted.borrow().is_empty()
    });
    clock.disconnect(before);
    clock.disconnect(after);
    let painted = painted.borrow();
    let (first_start, first) = painted[0];
    Frames {
        latency: first_start.duration_since(start) + first,
        first,
        longest: painted
            .iter()
            .map(|(_, duration)| *duration)
            .max()
            .unwrap_or_default(),
        count: painted.len(),
    }
}

/// `document` read from its file, and how long the read took.
fn timed_read(document: &Document) -> Duration {
    let done: Rc<Cell<Option<Duration>>> = Rc::default();
    let start = Instant::now();
    glib::spawn_future_local({
        let document = document.clone();
        let done = Rc::clone(&done);
        async move {
            document
                .load(super::pages::consented(&document), None)
                .await
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            done.set(Some(start.elapsed()));
        }
    });
    within_step("the read", || done.get().is_some());
    done.get().unwrap_or_default()
}

/// The length in characters of `document`'s longest line, read line by
/// line through the buffer's iterators, and how long that took.
fn longest_line(document: &Document) -> (i32, Duration) {
    let start = Instant::now();
    let mut iter = document.start_iter();
    let mut longest = 0;
    // The walk of `Document`'s own weighing, `longest_line`.
    loop {
        if iter.chars_in_line() > longest {
            let mut end = iter;
            if !end.ends_line() {
                end.forward_to_line_end();
            }
            longest = longest.max(end.line_offset());
        }
        if !iter.forward_line() {
            break;
        }
    }
    (longest, start.elapsed())
}

/// Measures one case and prints its line.
#[expect(
    clippy::too_many_lines,
    reason = "a measurement's steps in the order they run, each printed"
)]
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn measure(case: Case, scratch: &Path) {
    let file = scratch.join(case.file_name());
    std::fs::write(&file, case.text()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drafts = scratch.join("drafts");
    let window = window();
    let mut said = vec![format!("0202 case={case:?}")];
    let base = resident();
    let document = Document::for_file(&drafts, &gio::File::for_path(&file));
    let load = timed_read(&document);
    let loaded = resident();
    said.push(format!(
        "load_ms={} rss_load_kib={} characters={}",
        milliseconds(load),
        loaded.saturating_sub(base),
        document.char_count()
    ));
    let (longest, scan) = longest_line(&document);
    said.push(format!("scan_ms={} longest={longest}", milliseconds(scan)));
    // Plain first, as the large-file mode shows a document: no language,
    // so no context engine; then, where the text has a language,
    // highlighted. Whatever the policy decided at the read.
    document.leave_large_file_mode();
    let language = document.language();
    document.set_language(None::<&sourceview5::Language>);
    document.set_highlight_syntax(false);
    let page: Rc<RefCell<Option<Page>>> = Rc::default();
    let open = frames_after(&window, || {
        let made = Page::new(&document, &session().settings());
        window.add_page(&made, false);
        window.raise(&made);
        page.replace(Some(made));
    });
    let page = page
        .take()
        .unwrap_or_else(|| panic!("the page was not made"));
    document.set_highlight_matching_brackets(false);
    let (validated, validated_longest) = idle_after("the view's validation");
    said.push(format!(
        "frame_open={} validated_ms={}/{} rss_view_kib={}",
        open.said(),
        milliseconds(validated),
        milliseconds(validated_longest),
        resident().saturating_sub(loaded)
    ));
    let view = page.view();
    let end = frames_after(&window, || {
        document.place_cursor(&document.end_iter());
        view.jump_to_insert();
    });
    let edit = frames_after(&window, || document.insert_at_cursor("x"));
    said.push(format!(
        "frame_end_plain={} frame_edit_plain={}",
        end.said(),
        edit.said()
    ));
    let map = of_type::<SourceMap>(&page)
        .pop()
        .unwrap_or_else(|| panic!("the page has no map"));
    let mapped = frames_after(&window, || map.set_visible(true));
    let edit_mapped = frames_after(&window, || document.insert_at_cursor("x"));
    map.set_visible(false);
    drained();
    said.push(format!(
        "frame_map_shown={} frame_edit_map={}",
        mapped.said(),
        edit_mapped.said()
    ));
    if let Some(language) = &language {
        let top = frames_after(&window, || {
            document.place_cursor(&document.start_iter());
            view.jump_to_insert();
        });
        let before = resident();
        let start = Instant::now();
        document.set_language(Some(language));
        document.set_highlight_syntax(true);
        let enabled = start.elapsed();
        document.set_highlight_matching_brackets(true);
        let (analysed, analysed_longest) = idle_after("the analysis");
        let analysed_memory = resident().saturating_sub(before);
        let jump = frames_after(&window, || {
            document.place_cursor(&document.end_iter());
            view.jump_to_insert();
        });
        let edit = frames_after(&window, || document.insert_at_cursor("x"));
        said.push(format!(
            "frame_top_plain={} enable_ms={} analysed_ms={}/{} rss_analysed_kib={analysed_memory} frame_jump_on={} frame_edit_on={}",
            top.said(),
            milliseconds(enabled),
            milliseconds(analysed),
            milliseconds(analysed_longest),
            jump.said(),
            edit.said()
        ));
        // The whole text's highlighting, on a second document without a
        // view: what analysing it costs, in time and in memory.
        let other = Document::for_file(&drafts, &gio::File::for_path(&file));
        timed_read(&other);
        other.leave_large_file_mode();
        let before = resident();
        let start = Instant::now();
        other.ensure_highlight(&other.start_iter(), &other.end_iter());
        let highlighted = start.elapsed();
        said.push(format!(
            "highlight_ms={} rss_highlight_kib={}",
            milliseconds(highlighted),
            resident().saturating_sub(before)
        ));
    }
    println!("{}", said.join(" "));
    document.set_modified(false);
    window.destroy();
    drained();
}

/// Measurement 0202: each case `ATOMOS_MEASURE_0202` names, `source:1`
/// where it names none.
fn measured() {
    fresh_settings();
    let cases = std::env::var("ATOMOS_MEASURE_0202").unwrap_or_else(|_| "source:1".to_owned());
    let scratch = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for case in cases.split(',').map(Case::read) {
        measure(case, scratch.path());
    }
}

// The measurement 0418.

/// The main thread's time on a processor and waiting on its run queue,
/// from `/proc/thread-self/schedstat`.
fn scheduled() -> (Duration, Duration) {
    let said_by_the_kernel = std::fs::read_to_string("/proc/thread-self/schedstat")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut fields = said_by_the_kernel
        .split_whitespace()
        .map(|field| field.parse::<u64>().map(Duration::from_nanos));
    let mut next = || {
        fields
            .next()
            .and_then(Result::ok)
            .unwrap_or_else(|| panic!("schedstat said {said_by_the_kernel}"))
    };
    (next(), next())
}

/// What [`turned_until`] saw of the main loop.
struct Turns {
    /// How many times it dispatched.
    dispatches: u32,
    /// How long the dispatches that waited for nothing took.
    dispatching: Duration,
    /// The longest of them: the longest time the window could not answer.
    longest: Duration,
    /// How long it waited in `poll`, with the dispatch it woke for.
    waiting: Duration,
}

/// Turns the main loop until `done`, within [`STEP`], and says what it saw
/// ([`Turns`]). The bound is a timeout source above the work it bounds,
/// which wakes the wait.
fn turned_until(what: &str, done: impl Fn() -> bool) -> Turns {
    let out = Rc::new(Cell::new(false));
    let bound = glib::timeout_add_local_full(STEP.duration(), glib::Priority::HIGH, {
        let out = Rc::clone(&out);
        move || {
            out.set(true);
            glib::ControlFlow::Break
        }
    });
    let context = glib::MainContext::default();
    let mut turns = Turns {
        dispatches: 0,
        dispatching: Duration::ZERO,
        longest: Duration::ZERO,
        waiting: Duration::ZERO,
    };
    while !done() {
        assert!(!out.get(), "{what} took longer than {STEP:?}'s bound");
        let began = Instant::now();
        if context.iteration(false) {
            let took = began.elapsed();
            turns.dispatches += 1;
            turns.dispatching += took;
            turns.longest = turns.longest.max(took);
        } else {
            if context.iteration(true) {
                turns.dispatches += 1;
            }
            turns.waiting += began.elapsed();
        }
    }
    if !out.get() {
        bound.remove();
    }
    turns
}

/// The times without a frame from `start` to `end` among `frames`: the
/// longest, and the three longest written `<gap>@<its start>` in
/// milliseconds from `start`, the longest first.
fn frame_gaps(start: Instant, frames: &[Instant], end: Instant) -> (Duration, String) {
    let bounds: Vec<Instant> = std::iter::once(start)
        .chain(frames.iter().copied())
        .chain(std::iter::once(end))
        .collect();
    let gaps: Vec<(Duration, Duration)> = bounds
        .windows(2)
        .map(|pair| {
            (
                pair[1].saturating_duration_since(pair[0]),
                pair[0].saturating_duration_since(start),
            )
        })
        .collect();
    let longest = gaps.iter().map(|(gap, _)| *gap).max().unwrap_or_default();
    let mut longest_first = gaps;
    longest_first.sort_by_key(|(gap, _)| std::cmp::Reverse(*gap));
    let long: Vec<String> = longest_first
        .iter()
        .take(3)
        .map(|(gap, from)| format!("{}@{}", milliseconds(*gap), milliseconds(*from)))
        .collect();
    (longest, long.join(","))
}

/// Verifies: R12.6. Technique: scenario. Oracle: observation.
///
/// Measurement 0418: the document `ATOMOS_MEASURE_0418` names -- `at`, 10
/// MiB of C, the large size; `below`, a character less; `converted`, the
/// large size in an encoding named, UTF-8 --, opened as the window tests
/// open it, into a page of a window whose pages show the map, or with
/// `document` read at the large size into a document without a page; one
/// line beginning `0418`: how long the opening took, the main thread's
/// time on a processor and on its run queue, the main loop's dispatches,
/// the time of those that waited for nothing, the longest of them, and the
/// time it waited in `poll` ([`turned_until`]), the window's frames, the
/// longest time without one from the opening's start to its end and the
/// three longest with where they began ([`frame_gaps`]), when the read's
/// text began to move into the document, and the document's progress
/// notifications (the loader's steps, and the read's start and end). One
/// case a process.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn opening_measured() {
    let case = std::env::var("ATOMOS_MEASURE_0418").unwrap_or_else(|_| "at".to_owned());
    let length = match case.as_str() {
        "below" => LARGE - 1,
        "at" | "document" | "converted" => LARGE,
        _ => panic!("{case}: no case at, below, converted or document"),
    };
    let scratch = large_scratch();
    let window = mapped_window();
    let path = scratch.path().join("opened.c");
    std::fs::write(&path, c_text(usize::try_from(length).unwrap_or(usize::MAX)))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    let clock = window
        .frame_clock()
        .unwrap_or_else(|| panic!("the window has no frame clock"));
    let frames: Rc<RefCell<Vec<Instant>>> = Rc::default();
    let painted = clock.connect_after_paint({
        let frames = Rc::clone(&frames);
        move |_| frames.borrow_mut().push(Instant::now())
    });
    let read = Rc::new(Cell::new(false));
    let (on_processor, on_run_queue) = scheduled();
    let start = Instant::now();
    let document = if case == "document" {
        let document = Document::for_file(&scratch.path().join("drafts"), &file);
        glib::spawn_future_local({
            let document = document.clone();
            let read = Rc::clone(&read);
            async move {
                document
                    .load(super::pages::consented(&document), None)
                    .await
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                read.set(true);
            }
        });
        document
    } else {
        let encoding = (case == "converted").then_some("UTF-8");
        windows().open(&window, &file, encoding);
        window
            .visible_page()
            .unwrap_or_else(|| panic!("no page was opened"))
            .document()
    };
    let notifications = Rc::new(Cell::new(0_u32));
    let progress = document.connect_notify_local(Some("busy-progress"), {
        let notifications = Rc::clone(&notifications);
        move |_, _| notifications.set(notifications.get() + 1)
    });
    // The read's end: its text's first step into the document.
    let moved: Rc<Cell<Option<Instant>>> = Rc::default();
    let moving = document.connect_insert_text({
        let moved = Rc::clone(&moved);
        move |_, _, _| {
            if moved.get().is_none() {
                moved.set(Some(Instant::now()));
            }
        }
    });
    // The window tests' condition of an opened document (`opened`).
    let opened = || {
        read.get()
            || (document.file().is_some_and(|shown| shown.equal(&file))
                && !document.busy()
                && document.char_count() > 0)
    };
    let turns = turned_until("the opening", opened);
    let took = start.elapsed();
    let (processor, run_queue) = scheduled();
    clock.disconnect(painted);
    document.disconnect(progress);
    document.disconnect(moving);
    let frames = frames.borrow();
    let (longest_gap, long_gaps) = frame_gaps(start, &frames, start + took);
    println!(
        "0418 case={case} open_ms={} processor_ms={} run_queue_ms={} dispatches={} dispatching_ms={} longest_dispatch_ms={} waiting_ms={} frames={} longest_frame_gap_ms={} longest_frame_gaps_at_ms={} moved_from_ms={} notifications={} mode={:?} load={}",
        milliseconds(took),
        milliseconds(processor.saturating_sub(on_processor)),
        milliseconds(run_queue.saturating_sub(on_run_queue)),
        turns.dispatches,
        milliseconds(turns.dispatching),
        milliseconds(turns.longest),
        milliseconds(turns.waiting),
        frames.len(),
        milliseconds(longest_gap),
        long_gaps,
        moved.get().map_or_else(
            || "none".to_owned(),
            |moved| milliseconds(moved.saturating_duration_since(start))
        ),
        notifications.get(),
        document.large_file_mode(),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .split_whitespace()
            .next()
            .unwrap_or_default(),
    );
    document.set_modified(false);
    closed_with_fresh_preferences(&window);
}
