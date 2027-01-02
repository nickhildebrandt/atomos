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
//! `source:<MiB>`, `line:<characters>`, `plainline:<characters>`,
//! `lines:<characters a line>` or `nowrap:<characters a line>` -- and each
//! case prints one line beginning `0202`. One case a process keeps the
//! resident memory of one case apart from another's.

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
use atomos_quantity_notation::Count;
use atomos_syscall_process::random::Seeded;
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::{
    Document, LARGE, LARGEST, LONG_LINE, LargeFileMode, SLICE, SLICE_LINES, refusal,
};
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::page::Page;
use atomos_text_editor::settings::keys;
use atomos_text_editor::source_map::SourceMap;
use atomos_text_editor::statusbar::Statusbar;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::position::Position;
use atomos_text_editor_model::session::{Language, LanguageId};
use atomos_text_editor_model::weight::{LINE_BOUND, Weight};
use sourceview5::prelude::*;

use super::{
    Counted, drained, fresh_settings, half_read, of_type, opened, said, session, text_of, until,
    window, windows,
};

/// The tests of this part.
pub(super) fn large_file_tests() -> Vec<Test> {
    let mut tests = vec![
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
            "the_weight_of_a_text_read_is_the_one_gtk_s_buffer_holds",
            weighed_as_the_buffer_holds,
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
            "a_read_moves_a_text_of_short_lines_a_bounded_number_of_lines_a_step",
            short_lines_moved_in_bounded_steps,
        ),
        Test::new(
            "a_text_read_with_escapes_is_weighed_as_any_text_read",
            fallback_weighed,
        ),
        Test::new(
            "a_file_read_in_an_encoding_named_reads_u_0000_as_the_loader_s_escape_and_says_so",
            nul_escaped,
        ),
        Test::new(
            "a_read_shows_its_text_once_it_has_ended_and_stops_a_person_s_edits_meanwhile",
            shown_once_read,
        ),
        Test::new(
            "a_read_that_fails_or_is_cancelled_leaves_the_text_held_before",
            kept_when_not_read,
        ),
    ];
    tests.extend(bound_tests());
    tests.extend(measurements());
    tests
}

/// The tests of the bound on a line shown (the desktop's rule R12.7);
/// those of the bound on a read are `read_bound`'s.
fn bound_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_line_of_the_line_bound_opens_as_a_long_line_and_is_edited",
            line_bound_kept,
        ),
        Test::new(
            "a_line_past_the_line_bound_opens_read_only_wrapped_and_is_saved_as_read",
            wrapped_past_the_line_bound,
        ),
        Test::new(
            "a_position_in_a_wrapped_text_is_the_file_s_given_and_shown",
            wrapped_positions,
        ),
        Test::new(
            "a_wrapped_text_longer_than_a_step_is_saved_as_read_its_line_ends_whole",
            wrapped_saved_in_steps,
        ),
    ]
}

/// The measurements of this part, run by hand.
fn measurements() -> Vec<Test> {
    vec![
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
        Test::ignored(
            "the_opening_of_a_document_is_measured_step_by_step",
            "a measurement: run it with --ignored when a document's opening is measured again step by step (measurement 0483), on a build VM",
            steps_measured,
        ),
    ]
}

/// A scratch directory under Cargo's temporary directory of the target
/// (§5d rule 31): the large files the tests write are not put in the
/// system's, a RAM disk on the build machines.
pub(super) fn large_scratch() -> tempfile::TempDir {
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
    match mode {
        LargeFileMode::Large => {
            assert_eq!(
                banner_said(page),
                Some(translated(messages::LARGE_DOCUMENT))
            );
        }
        LargeFileMode::LongLine => {
            assert_eq!(banner_said(page), Some(translated(messages::LONG_LINES)));
        }
        // The banner of a wrapped text has no button to be found by.
        LargeFileMode::Wrapped(longest) => {
            let told = wrapped_said(longest);
            assert!(
                super::revealed_banners(page).contains(&told),
                "no banner says {told:?}"
            );
        }
    }
}

/// What the banner of a wrapped text whose longest line has `longest`
/// characters says: both counts grouped as the person's locale groups
/// them, the form chosen by the first.
fn wrapped_said(longest: u64) -> String {
    let notation = atomos_desktop_kit::numbers::notation();
    messages::counted(
        messages::WRAPPED_LINES,
        longest,
        &[
            &Count(longest).written(&notation),
            &Count(LINE_BOUND).written(&notation),
        ],
    )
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

/// What a document's opening did ([`opened_at_size`]).
struct Opening {
    /// The page shown.
    page: Page,
    /// How many steps moved the text read into the document.
    steps: usize,
    /// How many times the document's language changed.
    languages: usize,
}

/// The page of `contents` written to `name` in `scratch`, opened in
/// `window` as a person opens a file, once its opening has ended, and what
/// the opening did. The views' layout of the whole text and its
/// highlighting, which GTK and GtkSourceView do after it in the
/// background, are not waited for: at the large size they take 6 to 9 s
/// of a processor in a test build (measurement 0483), none of them the
/// subject of a test of the opening, and the window's closing ends them.
fn opened_at_size(window: &Window, scratch: &Path, name: &str, contents: &[u8]) -> Opening {
    let path = scratch.join(name);
    std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    windows().open(window, &file, None);
    // The read begins at the loop's next turn: what it does is heard from
    // its start.
    let document = super::page(window).document();
    let steps = Rc::new(Cell::new(0_usize));
    let moving = document.connect_insert_text({
        let steps = Rc::clone(&steps);
        move |_, _, _| steps.set(steps.get() + 1)
    });
    let languages = Rc::new(Cell::new(0_usize));
    let language_watch = document.connect_language_notify({
        let languages = Rc::clone(&languages);
        move |_| languages.set(languages.get() + 1)
    });
    let progressed = Rc::new(Cell::new(0_usize));
    let progress_watch = document.connect_busy_progress_notify({
        let progressed = Rc::clone(&progressed);
        move |_| progressed.set(progressed.get() + 1)
    });
    let start = Instant::now();
    let opening = waited(Timeout::Answer, || {
        document.file().is_some_and(|shown| shown.equal(&file))
            && !document.busy()
            && document.char_count() > 0
    });
    if let Err(missed) = opening {
        panic!(
            "the document opening {}; {}",
            said(&missed),
            read_progress(
                &document,
                contents.len(),
                progressed.get(),
                steps.get(),
                start
            )
        );
    }
    document.disconnect(moving);
    document.disconnect(language_watch);
    document.disconnect(progress_watch);
    Opening {
        page: super::page(window),
        steps: steps.get(),
        languages: languages.get(),
    }
}

/// Where the read of a document of `bytes` bytes was when its opening's
/// wait ended unmet: the loader's progress -- how often it told it, the
/// fraction of the bytes it had read, their count --, the steps of its text
/// moved into the document, whether the document was still busy, its
/// characters, the wait's time and the host's load average, so that a
/// missed opening names its cause in its first capture (the review of block
/// largedocument: six openings of the large size missed the bound in gate
/// runs, none of them reproduced).
fn read_progress(
    document: &Document,
    bytes: usize,
    told: usize,
    steps: usize,
    start: Instant,
) -> String {
    let fraction = document.busy_progress();
    // A count for a person to read, not a figure computed on.
    #[expect(clippy::cast_precision_loss, reason = "a fraction for a message")]
    let read = fraction * bytes as f64;
    format!(
        "the read: the loader told its progress {told} times, {fraction:.3} of {bytes} bytes \
         read (about {read:.0}); {steps} steps of the text moved in; busy {}, loading {}, \
         {} characters; {:.1} s since the opening, load average {}",
        document.busy(),
        document.loading(),
        document.char_count(),
        start.elapsed().as_secs_f64(),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_else(|error| said(&error))
            .trim(),
    )
}

/// How many steps a read moves a text of `characters` characters in, none
/// of whose line ends is `\r\n` and whose lines are longer than a step's
/// [`SLICE_LINES`] lines take of a [`SLICE`] (32 characters): one a
/// [`SLICE`].
fn steps_of(characters: u64) -> usize {
    usize::try_from(characters)
        .unwrap_or(usize::MAX)
        .div_ceil(SLICE)
}

/// Ends a test of an opening as [`closed_large`] does, the test's own hold
/// on the page let go first.
fn closed_after(opening: Opening, window: Window) {
    drop(opening);
    closed_large(window);
}

/// Ends a test: the window closed and let go, and the preferences fresh.
/// The test's own hold on the window is let go before the drain, as a
/// window a person closes is: a destroyed window still held keeps its
/// pages and their documents, and GtkSourceView then highlighted the whole
/// of a document no window showed, 10 MiB of C in the drain (measurement
/// 0483).
pub(super) fn closed_with_fresh_preferences(window: Window) {
    closing(&window);
    drop(window);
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

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A document one character below [`LARGE`] is highlighted as any
/// (M12.22, the policy of measurement 0202), the language the guess gives
/// set once, and its text moved in a [`SLICE`] a step.
fn below_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE - 1).unwrap_or(usize::MAX);
    let opened = opened_at_size(&window, scratch.path(), "below.c", &c_text(length));
    assert_eq!(
        u64::try_from(opened.page.document().char_count()).ok(),
        Some(LARGE - 1)
    );
    ordinary(&opened.page);
    assert_eq!(opened.steps, steps_of(LARGE - 1));
    assert_eq!(opened.languages, 1, "the language was not set once");
    closed_after(opened, window);
}

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A document of [`LARGE`] characters, the threshold itself, opens in the
/// large-file mode and says so in a banner (M12.22, the policy of
/// measurement 0202), its language set aside and never given, so that no
/// context engine is made for its text, and its text moved in a [`SLICE`]
/// a step.
fn at_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE).unwrap_or(usize::MAX);
    let opened = opened_at_size(&window, scratch.path(), "at.c", &c_text(length));
    assert_eq!(
        u64::try_from(opened.page.document().char_count()).ok(),
        Some(LARGE)
    );
    in_mode(&opened.page, LargeFileMode::Large);
    assert_eq!(opened.steps, steps_of(LARGE));
    assert_eq!(opened.languages, 0, "a language was set on a large text");
    closed_after(opened, window);
}

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A document one character above [`LARGE`] opens in the large-file mode
/// (M12.22, the policy of measurement 0202), no language given to its
/// text, and its text moved in a [`SLICE`] a step.
fn above_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE + 1).unwrap_or(usize::MAX);
    let opened = opened_at_size(&window, scratch.path(), "above.c", &c_text(length));
    in_mode(&opened.page, LargeFileMode::Large);
    assert_eq!(opened.steps, steps_of(LARGE + 1));
    assert_eq!(opened.languages, 0, "a language was set on a large text");
    closed_after(opened, window);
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
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A document with a line one character longer than [`LONG_LINE`] opens in
/// the large-file mode, whichever line it is, no language given to its
/// text (M12.22, the policy of measurement 0202).
fn long_line_over() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    let opened = opened_at_size(&window, scratch.path(), "above.c", &c_with_line(length));
    in_mode(&opened.page, LargeFileMode::LongLine);
    assert_eq!(opened.languages, 0, "a language was set on a long line");
    closed_after(opened, window);
}

/// Verifies: R12.6. Technique: partition. Oracle: reference.
///
/// The weight a read counts as it moves a text in is the one GTK's buffer
/// holds -- its characters and its longest line's, lines ended as the
/// buffer ends them --, for a text of each line end, in which the longest
/// line is the longest only where that line end ends a line: `\n`, `\r`,
/// `\r\n`, U+2029, and U+2028, which ends none; and characters of one to
/// four bytes. The reference is GTK's own buffer, its lines walked by its
/// iterators.
fn weighed_as_the_buffer_holds() {
    let texts = [
        "abcd\nefghij",
        "abcd\refghij",
        "abcd\r\nefghij",
        "abcd\u{2029}efghij",
        "abcd\u{2028}efghij",
        "\u{e4}\u{20ac}\u{1f600}\nab",
        "\r\n\r\n",
    ];
    for text in texts {
        let buffer = gtk::TextBuffer::new(None);
        buffer.set_text(text);
        let mut line = buffer.start_iter();
        let mut longest = 0;
        loop {
            let mut end = line;
            if !end.ends_line() {
                end.forward_to_line_end();
            }
            longest = longest.max(end.line_offset());
            if !line.forward_line() {
                break;
            }
        }
        let weight = Weight::of(text);
        assert_eq!(
            (weight.characters(), weight.longest_line()),
            (
                u64::try_from(buffer.char_count()).unwrap_or(u64::MAX),
                u64::try_from(longest).unwrap_or(u64::MAX)
            ),
            "{text:?}"
        );
    }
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
/// and CONTRIBUTING §5d rule 55: a size set against a limit is rounded up
/// where it is what exceeds it, 400,000,001 bytes "401 MB" against the
/// largest's "400 MB".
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
    let told = "The file is 401\u{a0}MB, larger than the 400\u{a0}MB the Text Editor opens";
    assert_eq!(error.message(), told);
    assert_eq!(document.char_count(), 0);
    assert!(document.read_failed());
    assert!(
        of_type::<gtk::Label>(&page)
            .iter()
            .any(|label| label.label() == told && revealed(label)),
        "the info bar does not say the refusal"
    );
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A step holds at most [`SLICE_LINES`] lines, so that its time is bounded
/// by its lines as well as by its characters (measurement 0483): the lines
/// of a step at the bound and past it, the steps counted by hand.
///
/// A text of lines of two characters, three steps' lines and five more --
/// far fewer characters than a [`SLICE`] --, read by GtkSourceView's loader
/// and in an encoding named: each read moves it in four steps, none of
/// more than [`SLICE_LINES`] line ends, and the document holds the text.
fn short_lines_moved_in_bounded_steps() {
    let lines = 3 * SLICE_LINES + 5;
    let scratch = large_scratch();
    let window = window();
    let text = "ab\n".repeat(lines);
    let path = scratch.path().join("short.txt");
    std::fs::write(&path, &text).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    let steps: Rc<RefCell<Vec<usize>>> = Rc::default();
    let handler = document.connect_insert_text({
        let steps = Rc::clone(&steps);
        move |_, _, step| steps.borrow_mut().push(step.matches('\n').count())
    });
    for charset in [None, Some("UTF-8")] {
        steps.borrow_mut().clear();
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
        // The last line end is the buffer's implicit one, not moved.
        assert_eq!(
            *steps.borrow(),
            [SLICE_LINES, SLICE_LINES, SLICE_LINES, 4],
            "the line ends of each step in {charset:?}"
        );
        assert_eq!(text_of(&document), text.trim_end_matches('\n'));
    }
    document.disconnect(handler);
    closed_with_fresh_preferences(window);
}

/// A text of 6,000 characters on its first line, marked UTF-8 by its byte
/// order mark, and a byte of no UTF-8 after it, which the read shows as its
/// code (`encoding::Reading::Shown`): a line of more than [`LONG_LINE`]
/// characters, and no more than [`LINE_BOUND`].
fn escaped_long_line() -> Vec<u8> {
    let mut contents = b"\xef\xbb\xbf".to_vec();
    contents.extend_from_slice(&b"ascii ".repeat(1000));
    contents.extend_from_slice(b"\ncaf\xe9\n");
    contents
}

/// Verifies: R12.6. Technique: decision-table. Oracle: specification.
///
/// A text read with escapes -- a byte of no UTF-8 in a file its mark says
/// is UTF-8, shown as its code (`CONVERSION_FALLBACK`) -- is weighed as any
/// text read: with a line of more than [`LONG_LINE`] characters it is shown
/// in the large-file mode, its language set aside, whether read again into
/// a page that highlighted C or opened anew; the read says its escapes.
/// Before the review of block largedocument a read that fell back on
/// escapes was never weighed.
fn fallback_weighed() {
    let scratch = large_scratch();
    let window = window();
    let (page, file) = opened(&window, scratch.path(), "small.c", b"int a;\n");
    let document = page.document();
    assert_eq!(
        document
            .language()
            .map(|language| language.id().to_string())
            .as_deref(),
        Some("c")
    );
    let path = file
        .path()
        .unwrap_or_else(|| panic!("the file has no path"));
    std::fs::write(&path, escaped_long_line()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let reading = document.clone();
    let read = completed("the reading again", async move {
        reading
            .reload(super::pages::consented(&reading), None)
            .await
            .map(|_| ())
    });
    assert!(read.is_ok(), "the text was not read: {read:?}");
    assert!(
        document.failure().is_some_and(|failure| {
            failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        }),
        "the escapes were not said"
    );
    assert_eq!(
        document.large_file_mode(),
        Some(LargeFileMode::LongLine),
        "a text read again with escapes was not weighed"
    );
    assert!(
        document.language().is_none(),
        "a long line kept its language"
    );
    document.set_modified(false);
    let (page, _) = opened(&window, scratch.path(), "mixed.c", &escaped_long_line());
    let document = page.document();
    assert!(
        document.failure().is_some_and(|failure| {
            failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        }),
        "the escapes were not said"
    );
    assert_eq!(
        document.large_file_mode(),
        Some(LargeFileMode::LongLine),
        "a text opened with escapes was not weighed"
    );
    assert!(
        document.language().is_none(),
        "a long line was given its language"
    );
    document.set_modified(false);
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.6. Technique: boundary. Oracle: specification.
///
/// A file holding U+0000, read in an encoding a person names, is read whole
/// -- the character as GtkSourceView's loader writes the byte 0, the escape
/// `\00` (the test `standard_input_no_encoding_reads_is_said`) --, and the
/// read says so as the loader's does: no character is lost without a word.
/// The file carries UTF-8's mark: one with a zero byte and none is no text,
/// and is not opened (the coordinator's ruling on U+0000 of 2026-12-29); the
/// mark's three bytes read in Latin-1 are three characters of their own.
/// GTK's buffer refuses a text holding U+0000; before the review of block
/// largedocument the step that held one was lost, and its characters
/// counted all the same. The loader's own read of the file is no reference:
/// GtkSourceView 5.16 writes `a\00\00\00\00\00` for it, every byte after
/// the U+0000 as `\00` (measurement 0483).
fn nul_escaped() {
    let scratch = large_scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "nul.txt", b"\xef\xbb\xbfa\0b\nc\n");
    let document = page.document();
    let reading = document.clone();
    let read = completed("the reading in Latin-1", async move {
        reading
            .reload(super::pages::consented(&reading), Some("ISO-8859-1"))
            .await
            .map(|_| ())
    });
    assert!(read.is_ok(), "the text was not read: {read:?}");
    assert_eq!(
        text_of(&document),
        "\u{ef}\u{bb}\u{bf}a\\00b\nc",
        "U+0000 was not read as the loader's escape"
    );
    assert_eq!(
        document.char_count(),
        10,
        "the characters read are not the buffer's"
    );
    assert_eq!(document.charset(), "ISO-8859-1");
    assert!(
        document.failure().is_some_and(|failure| {
            failure.matches(sourceview5::FileLoaderError::ConversionFallback)
        }),
        "the page does not say the escape"
    );
    assert!(
        !document.read_failed(),
        "a text read whole was called unread"
    );
    assert_eq!(
        super::pages::info_shown(&page).as_deref(),
        Some("encoding"),
        "the page does not offer another encoding"
    );
    document.set_modified(false);
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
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
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// A document whose longest line has [`LINE_BOUND`] characters, the bound
/// itself, is shown as read, no line wrapped, in the large-file mode of a
/// long line, a person's edit goes in, and a copy and a cut take the text
/// as it is shown, the cut taking it out: the bound's value just below the
/// wrapping that [`wrapped_past_the_line_bound`] meets one past it.
fn line_bound_kept() {
    let scratch = large_scratch();
    let window = mapped_window();
    let contents = c_with_line(usize::try_from(LINE_BOUND).unwrap_or(usize::MAX));
    let page = opened_large(&window, scratch.path(), "bound.c", &contents);
    let document = page.document();
    in_mode(&page, LargeFileMode::LongLine);
    assert!(!document.is_wrapped());
    assert_eq!(document.line_count(), 4);
    assert_eq!(document.saved_text().as_bytes(), contents.as_slice());
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    assert!(text_of(&document).starts_with("typed int first;"));
    document.select_range(&document.start_iter(), &document.iter_at_offset(6));
    page.view().emit_copy_clipboard();
    assert_eq!(clipboard_text(&page), "typed ");
    document.select_range(&document.iter_at_offset(6), &document.iter_at_offset(9));
    page.view().emit_cut_clipboard();
    assert_eq!(clipboard_text(&page), "int");
    assert!(text_of(&document).starts_with("typed  first;"));
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7. Technique: boundary, state-transition. Oracle:
/// specification.
///
/// A document whose longest line has one character more than
/// [`LINE_BOUND`] opens wrapped -- that line broken once, before its last
/// character, the others as they were --, read-only, not highlighted, and
/// its banner says so with the longest line's length and offers no way
/// out; neither the banner's way out nor a language chosen leaves the mode,
/// the language chosen remembered; no edit goes in, a person's nor the
/// program's. Its text is saved as it was read, never as it is shown: its
/// draft's text, a save to its own file and a copy saved elsewhere hold the
/// bytes read. A read of the file without the long line leaves the mode.
fn wrapped_past_the_line_bound() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LINE_BOUND).unwrap_or(usize::MAX) + 1;
    let contents = c_with_line(length);
    let page = opened_large(&window, scratch.path(), "past.c", &contents);
    let document = page.document();
    in_mode(&page, LargeFileMode::Wrapped(LINE_BOUND + 1));
    assert!(document.is_wrapped());
    let told = wrapped_said(LINE_BOUND + 1);
    assert!(
        of_type::<adw::Banner>(&page)
            .iter()
            .filter(|banner| banner.title() == told)
            .all(|banner| banner.button_label().as_deref().is_none_or(str::is_empty)),
        "the banner of a wrapped text offers a way out"
    );
    let shown = text_of(&document);
    let lines: Vec<usize> = shown.split('\n').map(|line| line.chars().count()).collect();
    assert_eq!(
        lines,
        vec![
            10,
            0,
            usize::try_from(LINE_BOUND).unwrap_or(usize::MAX),
            1,
            9
        ]
    );
    document.leave_large_file_mode();
    let python = sourceview5::LanguageManager::default()
        .language("python3")
        .unwrap_or_else(|| panic!("GtkSourceView knows no Python"));
    document.choose_language(Some(&python));
    drained();
    in_mode(&page, LargeFileMode::Wrapped(LINE_BOUND + 1));
    assert_eq!(
        document.language_choice(),
        Some(Language::Id(
            "python3"
                .parse()
                .unwrap_or_else(|error| panic!("{}", said(&error)))
        ))
    );
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    document.insert_at_cursor("written ");
    let (mut start, mut end) = document.bounds();
    document.delete(&mut start, &mut end);
    assert_eq!(
        text_of(&document),
        shown,
        "an edit went into a wrapped text"
    );
    assert!(!document.is_modified());
    copied_as_read(&page, &contents, &shown);
    let file = document
        .file()
        .unwrap_or_else(|| panic!("the document has no file"));
    let path = file
        .path()
        .unwrap_or_else(|| panic!("the file has no path"));
    let saving = document.clone();
    completed("the save", async move { saving.save(None).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        super::bytes(&path),
        contents,
        "the save wrote the wrapped lines"
    );
    assert!(!document.is_modified());
    let copy = gio::File::for_path(scratch.path().join("copy.c"));
    let saving = document.clone();
    let target = copy.clone();
    completed("the copy", async move { saving.save(Some(&target)).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let copied = copy
        .path()
        .unwrap_or_else(|| panic!("the copy has no path"));
    assert_eq!(
        super::bytes(&copied),
        contents,
        "the copy holds the wrapped lines"
    );
    assert_eq!(text_of(&document), shown, "the save changed the text shown");
    // The document's file is the copy now, saved as its file.
    let long = usize::try_from(LONG_LINE).unwrap_or(usize::MAX) + 1;
    std::fs::write(&copied, c_with_line(long)).unwrap_or_else(|error| panic!("{}", said(&error)));
    read_again_from_its_file(&page);
    assert!(!document.is_wrapped());
    unwrapped_again(&page);
    closed_with_fresh_preferences(window);
}

/// Asserts that a selection of `page`'s wrapped text across its break is
/// copied as it was read, by a copy and by a cut, which takes nothing out
/// of the `shown` text; the whole text likewise, as the `contents` read
/// without their last line end, and as saved and counted.
fn copied_as_read(page: &Page, contents: &[u8], shown: &str) {
    let document = page.document();
    let break_at = i32::try_from(12 + LINE_BOUND).unwrap_or(i32::MAX);
    document.select_range(
        &document.iter_at_offset(break_at - 2),
        &document.iter_at_offset(break_at + 2),
    );
    page.view().emit_copy_clipboard();
    assert_eq!(clipboard_text(page), "xxx");
    document.select_range(
        &document.iter_at_offset(break_at - 1),
        &document.iter_at_offset(break_at + 1),
    );
    page.view().emit_cut_clipboard();
    assert_eq!(clipboard_text(page), "x");
    assert_eq!(text_of(&document), shown, "a cut went into a wrapped text");
    super::activate(page, "page.copy-all");
    assert_eq!(
        clipboard_text(page).as_bytes(),
        contents.strip_suffix(b"\n").unwrap_or(contents)
    );
    assert_eq!(document.saved_text().as_bytes(), contents);
    assert_eq!(
        document.text_as_read().as_bytes(),
        contents.strip_suffix(b"\n").unwrap_or(contents),
        "the text counted holds the breaks"
    );
}

/// The text on `page`'s clipboard.
fn clipboard_text(page: &Page) -> String {
    let clipboard = page.clipboard();
    completed("the clipboard", async move {
        clipboard.read_text_future().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .map_or_else(
        || panic!("the clipboard holds no text"),
        |text| text.to_string(),
    )
}

/// Asserts that `page`, read again after it was wrapped with a line past
/// [`LONG_LINE`] and within [`LINE_BOUND`], is in the large-file mode of a
/// long line -- its banner's button, gone while it was wrapped, back -- in
/// the language a person chose while it was wrapped, set aside, and its
/// text editable.
fn unwrapped_again(page: &Page) {
    let document = page.document();
    // The banner of a long line is found by its button.
    in_mode(page, LargeFileMode::LongLine);
    assert!(matches!(
        document.language_choice(),
        Some(Language::Id(id)) if id.as_str() == "python3"
    ));
    let before = document.char_count();
    document.place_cursor(&document.start_iter());
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    assert_eq!(
        document.char_count(),
        before + 6,
        "a person could not edit a text read again unwrapped"
    );
    assert!(text_of(&document).starts_with("typed "));
    document.set_modified(false);
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// A position in a text shown wrapped is the file's, given or shown: the
/// command line's line and column and the go-to-line bar's are placed in
/// the text as it was read -- a column past a break, a line after one --;
/// the cursor's position, as the document, the page and the status bar
/// give it, is read back so; and a selection across a break counts the
/// characters read, not the break.
fn wrapped_positions() {
    let scratch = large_scratch();
    let window = window();
    let bound = usize::try_from(LINE_BOUND).unwrap_or(usize::MAX);
    let column = |index: u64| u32::try_from(index).unwrap_or(u32::MAX);
    let contents = format!(
        "int first;\n\n{}y{}z tail\nint last;\n",
        "x".repeat(bound),
        "x".repeat(bound - 1)
    );
    let asked = gio::File::for_path(scratch.path().join("positions.c"));
    session().open_at(
        &asked,
        Target::At(Position {
            line: 3,
            column: Some(column(2 * LINE_BOUND + 1)),
        }),
    );
    let page = opened_large(&window, scratch.path(), "positions.c", contents.as_bytes());
    let document = page.document();
    assert!(document.is_wrapped());
    let at_cursor = || document.iter_at_mark(&document.get_insert()).char();
    assert_eq!(at_cursor(), 'z', "the command line's column");
    assert_eq!(
        document.cursor(),
        Position {
            line: 3,
            column: Some(column(2 * LINE_BOUND + 1))
        }
    );
    assert_eq!(page.position(), format!("Ln 3, Col {}", 2 * LINE_BOUND + 1));
    assert!(page.go_to(&format!("3:{}", LINE_BOUND + 1)));
    assert_eq!(at_cursor(), 'y', "the go-to-line bar's column");
    assert_eq!(page.position(), format!("Ln 3, Col {}", LINE_BOUND + 1));
    assert!(page.go_to("4"));
    assert_eq!(at_cursor(), 'i', "the line after the wrapped one");
    assert_eq!(
        document.cursor(),
        Position {
            line: 4,
            column: Some(1)
        }
    );
    // A selection across the first break: two characters read.
    let place = |column: u64| {
        document.place_cursor_at(Target::At(Position {
            line: 3,
            column: Some(u32::try_from(column).unwrap_or(u32::MAX)),
        }));
        document.iter_at_mark(&document.get_insert())
    };
    let start = place(LINE_BOUND);
    let end = place(LINE_BOUND + 2);
    document.select_range(&end, &start);
    drained();
    let bar = of_type::<Statusbar>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the window has no status bar"));
    let shown: Vec<String> = of_type::<gtk::Label>(&bar)
        .iter()
        .map(|label| label.label().to_string())
        .collect();
    assert!(shown.contains(&"2".to_owned()), "{shown:?}");
    assert!(
        shown.contains(&format!("Ln 3, Col {}", LINE_BOUND + 2)),
        "{shown:?}"
    );
    closed_with_fresh_preferences(window);
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// A wrapped text longer than a step of the copy a save writes ([`SLICE`]
/// characters), its lines ended by `\r\n` and one of them parted by the
/// step's end, is saved as it was read, byte for byte: the copy's steps
/// keep a line end of two characters whole.
fn wrapped_saved_in_steps() {
    let scratch = large_scratch();
    let window = mapped_window();
    let bound = usize::try_from(LINE_BOUND).unwrap_or(usize::MAX);
    let mut contents = format!("{}\r\n", "x".repeat(bound + 1));
    // Shown, the line above holds a break: the `\r` of the last line of
    // `a` ends the step, its `\n` begins the next.
    let filler = SLICE - 1 - (contents.len() + 1);
    contents.push_str(&format!("{}\r\n", "a".repeat(78)).repeat(filler / 80));
    contents.push_str(&"a".repeat(filler % 80));
    contents.push_str("\r\ntail\r\n");
    let page = opened_large(&window, scratch.path(), "steps.txt", contents.as_bytes());
    let document = page.document();
    assert!(document.is_wrapped());
    let mut at = document.iter_at_offset(i32::try_from(SLICE).unwrap_or(i32::MAX));
    assert_eq!(at.char(), '\n');
    assert!(
        at.backward_char() && at.char() == '\r',
        "no line end parted"
    );
    let copy = gio::File::for_path(scratch.path().join("copy.txt"));
    let saving = document.clone();
    let target = copy.clone();
    completed("the copy", async move { saving.save(Some(&target)).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let copied = copy
        .path()
        .unwrap_or_else(|| panic!("the copy has no path"));
    assert_eq!(super::bytes(&copied), contents.as_bytes());
    closed_with_fresh_preferences(window);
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
    /// [`LARGE`] characters of no language in lines of so many characters:
    /// what a text of one long line shows wrapped at that many.
    Lines(usize),
    /// The same lines in a view that does not wrap them, a preference a
    /// person may set: every line on the screen a paragraph laid out whole.
    NoWrap(usize),
}

impl Case {
    /// The case `written` names: `prose:<MiB>`, `source:<MiB>`,
    /// `line:<characters>`, `plainline:<characters>`,
    /// `lines:<characters a line>`, `nowrap:<characters a line>`.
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
            "lines" => Self::Lines(length),
            "nowrap" => Self::NoWrap(length),
            _ => panic!("{written}: no kind {kind}"),
        }
    }

    /// The file's name, whose suffix GtkSourceView guesses the language by.
    const fn file_name(self) -> &'static str {
        match self {
            Self::Prose(_) | Self::PlainLine(_) | Self::Lines(_) | Self::NoWrap(_) => "prose.txt",
            Self::Source(_) | Self::Line(_) => "source.c",
        }
    }

    /// The case's text.
    fn text(self) -> Vec<u8> {
        match self {
            Self::Prose(mebibytes) => prose(mebibytes * MEBIBYTE),
            Self::Source(mebibytes) => source(mebibytes * MEBIBYTE),
            Self::Line(characters) | Self::PlainLine(characters) => line(characters),
            Self::Lines(width) | Self::NoWrap(width) => {
                lines_of(usize::try_from(LARGE).unwrap_or(usize::MAX), width)
            }
        }
    }
}

/// Prose of `length` bytes: lines of words of about 80 characters, the
/// words picked by the workspace's one seeded stream from a fixed seed.
fn prose(length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length + 100);
    let mut stream = Seeded::new(1);
    let most = u64::try_from(WORDS.len() - 1).unwrap_or(0);
    let mut column = 0;
    while text.len() < length {
        let word = WORDS[usize::try_from(stream.up_to(most)).unwrap_or(0)];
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

/// `characters` characters of [`line`]'s C in lines of `width` characters
/// each, the last perhaps shorter, the line ends counted among them.
fn lines_of(characters: usize, width: usize) -> Vec<u8> {
    let one = line(width);
    let mut text = Vec::with_capacity(characters + width + 1);
    while text.len() < characters {
        text.extend_from_slice(&one);
        text.push(b'\n');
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
/// that took, the longest one iteration of the loop took -- the longest a
/// frame or a key pressed waited meanwhile --, and how many iterations
/// dispatched: a count beside the time, not free of the clock --
/// measurement 0483 found it within 4 % from round to round at 5 and 10
/// MiB, where the time spread far more, and at 1 MiB some rounds at half
/// or twice the others' turns.
fn idle_after(what: &str) -> (Duration, Duration, usize) {
    let began = Instant::now();
    let within = atomos_testkit::own_time::Within::new(STEP.duration());
    let context = glib::MainContext::default();
    let mut longest = Duration::ZERO;
    let mut turns = 0;
    loop {
        let start = Instant::now();
        let dispatched = context.iteration(false);
        longest = longest.max(start.elapsed());
        if !dispatched {
            return (began.elapsed(), longest, turns);
        }
        turns += 1;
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
    // The walk `Document`'s weighing made until measurement 0483 counted
    // the lines as the read moves them in.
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
    if let Case::NoWrap(_) = case {
        session()
            .settings()
            .set_boolean(keys::WRAP_TEXT, false)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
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
    let (validated, validated_longest, _) = idle_after("the view's validation");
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
        let (analysed, analysed_longest, _) = idle_after("the analysis");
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
    closed_with_fresh_preferences(window);
}

// The measurement 0483.

/// The kinds of text measurement 0483 opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Prose in lines of about 80 characters, in a file of no language.
    Prose,
    /// Lines of four characters, in a file of no language: the most lines
    /// a mebibyte holds of the three.
    Short,
    /// Rust source, highlighted below the large size.
    Rust,
}

impl Kind {
    /// The kind `written` names: `prose`, `short` or `rust`.
    fn read(written: &str) -> Self {
        match written {
            "prose" => Self::Prose,
            "short" => Self::Short,
            "rust" => Self::Rust,
            _ => panic!("{written}: no kind prose, short or rust"),
        }
    }

    /// The file's name, whose suffix GtkSourceView guesses the language by.
    const fn file_name(self) -> &'static str {
        match self {
            Self::Prose => "prose.txt",
            Self::Short => "short.txt",
            Self::Rust => "source.rs",
        }
    }

    /// A text of this kind of `length` bytes.
    fn text(self, length: usize) -> Vec<u8> {
        match self {
            Self::Prose => prose(length),
            Self::Short => short_lines(length),
            Self::Rust => rust_source(length),
        }
    }
}

/// Lines of four characters, `length` bytes, numbered in base 36.
fn short_lines(length: usize) -> Vec<u8> {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut text = Vec::with_capacity(length + 5);
    let mut number = 0_usize;
    while text.len() < length {
        let mut rest = number;
        for _ in 0..4 {
            text.push(DIGITS[rest % 36]);
            rest /= 36;
        }
        text.push(b'\n');
        number += 1;
    }
    text.truncate(length);
    text
}

/// Rust source of `length` bytes: documented functions with a match, a
/// string, numbers and a comment, each numbered.
fn rust_source(length: usize) -> Vec<u8> {
    let mut text = Vec::with_capacity(length + 400);
    let mut number = 0_u64;
    while text.len() < length {
        number += 1;
        text.extend_from_slice(
            format!(
                "/// Doubles `value` where `name` is given, else returns it.\n\
                 pub fn function_{number}(value: u32, name: &str) -> u32 {{\n\
                 \x20   match name.chars().next() {{\n\
                 \x20       Some(first) if value > 10 => value * 2 + 0x1f, // doubled\n\
                 \x20       _ => {{\n\
                 \x20           println!(\"{{name}}: {{value}}\");\n\
                 \x20           value\n\
                 \x20       }}\n\
                 \x20   }}\n\
                 }}\n\n"
            )
            .as_bytes(),
        );
    }
    text.truncate(length);
    text
}

/// Verifies: R12.6. Technique: scenario. Oracle: observation.
///
/// Measurement 0483: the documents `ATOMOS_MEASURE_0483` names,
/// comma-separated, each `<kind>:<MiB>` ([`Kind`]), opened as a person
/// opens a file -- `Windows::open` into a window whose pages show the map
/// -- each in a window of its own; one line beginning `0483` a document:
///
/// - `bytes_ms`, the file's bytes read by GIO alone, beforehand;
/// - `loader_ms`, from the opening to the first step of its text into the
///   document: GtkSourceView's loader reading, detecting the encoding,
///   decoding and writing into the buffer no view shows;
/// - `move_ms` and `steps`, the move of the text into the document, from
///   its first step to its last;
/// - `end_ms`, from the move's last step to the document's being idle: the
///   language guessed and the text weighed, the session told;
/// - `open_ms`, the whole opening, the window tests' condition of an
///   opened document, and `longest_dispatch_ms`, the longest one turn of
///   the main loop took meanwhile ([`turned_until`]);
/// - `frame_ms`, from the opening to the end of the first frame drawn
///   after it, the text shown;
/// - `background_ms`, `background_longest_ms` and `background_turns`: what
///   the main loop had left to do after it until nothing was --
///   `GtkTextView`'s layout of the whole text, GtkSourceView's highlighting
///   of it --, its longest turn, and how many turns it took
///   ([`idle_after`]);
/// - `highlight_ms`, the whole text's highlighting on a document of its own
///   without a view, where it has a language and is not large;
/// - `guess_ms`, `language_ms` and `highlighting_on_ms`, the three steps of
///   the read's end that give a highlighted document its language, each
///   timed apart on the document opened, once its background is done, its
///   language and highlighting taken off beforehand: GtkSourceView's guess
///   from the file's name and content type, as the read guesses it; the
///   language set (`set_language`); and the highlighting turned on
///   (`set_highlight_syntax`); `none` where the document has no language or
///   is large;
/// - `rss_open_kib` and `rss_background_kib`, the resident memory the
///   opening and the background added; and the large-file mode, the
///   language, the characters and the load average.
///
/// One case a process keeps the memory of one apart from another's.
#[expect(
    clippy::too_many_lines,
    reason = "a measurement's steps in the order they run, each printed"
)]
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn steps_measured() {
    let cases = std::env::var("ATOMOS_MEASURE_0483").unwrap_or_else(|_| "prose:1".to_owned());
    for case in cases.split(',') {
        let (kind, mebibytes) = case
            .split_once(':')
            .unwrap_or_else(|| panic!("{case}: no <kind>:<MiB>"));
        let kind = Kind::read(kind);
        let mebibytes: usize = mebibytes
            .parse()
            .unwrap_or_else(|error| panic!("{case}: {}", said(&error)));
        let scratch = large_scratch();
        let path = scratch.path().join(kind.file_name());
        std::fs::write(&path, kind.text(mebibytes * MEBIBYTE))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let file = gio::File::for_path(&path);
        let bytes = {
            let file = file.clone();
            let start = Instant::now();
            completed("the bytes' read", async move {
                file.load_bytes_future().await.map(|_| ())
            })
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            start.elapsed()
        };
        let window = mapped_window();
        let clock = window
            .frame_clock()
            .unwrap_or_else(|| panic!("the window has no frame clock"));
        let frames: Rc<RefCell<Vec<Instant>>> = Rc::default();
        let painted = clock.connect_after_paint({
            let frames = Rc::clone(&frames);
            move |_| frames.borrow_mut().push(Instant::now())
        });
        let base = resident();
        let start = Instant::now();
        windows().open(&window, &file, None);
        let document = window
            .visible_page()
            .unwrap_or_else(|| panic!("no page was opened"))
            .document();
        let moved: Rc<RefCell<Vec<Instant>>> = Rc::default();
        let moving = document.connect_insert_text({
            let moved = Rc::clone(&moved);
            move |_, _, _| moved.borrow_mut().push(Instant::now())
        });
        let opened = || {
            document.file().is_some_and(|shown| shown.equal(&file))
                && !document.busy()
                && document.char_count() > 0
        };
        let turns = turned_until("the opening", opened);
        let open = start.elapsed();
        let rss_open = resident().saturating_sub(base);
        document.disconnect(moving);
        let frames_before = frames.borrow().len();
        turned_until("the first frame after the opening", || {
            frames.borrow().len() > frames_before
        });
        let frame = frames.borrow()[frames_before].saturating_duration_since(start);
        clock.disconnect(painted);
        let before_background = resident();
        let (background, background_longest, background_turns) = idle_after("the background");
        let rss_background = resident().saturating_sub(before_background);
        let moved = moved.borrow();
        let first_step = moved.first().copied().unwrap_or(start);
        let last_step = moved.last().copied().unwrap_or(start);
        let (guess, language, highlighting_on) = match document.language() {
            Some(language) if document.large_file_mode().is_none() => {
                let content_type = file
                    .query_info(
                        gio::FILE_ATTRIBUTE_STANDARD_CONTENT_TYPE,
                        gio::FileQueryInfoFlags::NONE,
                        gio::Cancellable::NONE,
                    )
                    .unwrap_or_else(|error| panic!("{}", said(&error)))
                    .content_type();
                let manager = sourceview5::LanguageManager::default();
                let start = Instant::now();
                let guessed =
                    manager.guess_language(Some(kind.file_name()), content_type.as_deref());
                let guess = start.elapsed();
                assert_eq!(
                    guessed.as_ref(),
                    Some(&language),
                    "the guess differs from the read's"
                );
                document.set_highlight_syntax(false);
                document.set_language(None::<&sourceview5::Language>);
                idle_after("the language taken off");
                let start = Instant::now();
                document.set_language(Some(&language));
                let given = start.elapsed();
                let start = Instant::now();
                document.set_highlight_syntax(true);
                let on = start.elapsed();
                idle_after("the highlighting turned on again");
                (milliseconds(guess), milliseconds(given), milliseconds(on))
            }
            _ => ("none".to_owned(), "none".to_owned(), "none".to_owned()),
        };
        let highlight = match document.language() {
            Some(_) if document.large_file_mode().is_none() => {
                let other =
                    Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
                timed_read(&other);
                let start = Instant::now();
                other.ensure_highlight(&other.start_iter(), &other.end_iter());
                milliseconds(start.elapsed())
            }
            _ => "none".to_owned(),
        };
        println!(
            "0483 case={case} characters={} lines={} mode={:?} language={} bytes_ms={} loader_ms={} move_ms={} steps={} end_ms={} open_ms={} longest_dispatch_ms={} frame_ms={} background_ms={} background_longest_ms={} background_turns={background_turns} highlight_ms={highlight} guess_ms={guess} language_ms={language} highlighting_on_ms={highlighting_on} rss_open_kib={rss_open} rss_background_kib={rss_background} load={}",
            document.char_count(),
            document.line_count(),
            document.large_file_mode(),
            document
                .language()
                .map_or_else(|| "none".to_owned(), |language| language.id().to_string()),
            milliseconds(bytes),
            milliseconds(first_step.saturating_duration_since(start)),
            milliseconds(last_step.saturating_duration_since(first_step)),
            moved.len(),
            milliseconds((start + open).saturating_duration_since(last_step)),
            milliseconds(open),
            milliseconds(turns.longest),
            milliseconds(frame),
            milliseconds(background),
            milliseconds(background_longest),
            std::fs::read_to_string("/proc/loadavg")
                .unwrap_or_else(|error| panic!("{}", said(&error)))
                .split_whitespace()
                .next()
                .unwrap_or_default(),
        );
        drop(moved);
        document.set_modified(false);
        closed_with_fresh_preferences(window);
    }
}
