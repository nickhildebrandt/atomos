// SPDX-License-Identifier: GPL-3.0-or-later

//! Large files (roadmap M12.22): a document of [`LARGE`] characters or
//! more, or with a line of more than [`LONG_LINE`], opens in the large-file
//! mode -- its language set aside, so its syntax and matching brackets not
//! highlighted, the map hidden, a banner saying why, whose button
//! highlights it anyway --; a chosen language leaves the mode, a language
//! remembered is kept through it; a read that finds the text smaller
//! leaves the mode; standard input is weighed as a file is; and a file of
//! more than [`LARGEST`] bytes is refused before it is read, its size
//! named.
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
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
<<<<<<< 0f483eae02
use atomos_desktop_testkit::main_loop;
||||||| 9cf6fc58702b
=======
use atomos_desktop_testkit::wait::{completed, waited};
>>>>>>> caa90019f4
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::document::{Document, LARGE, LARGEST, LONG_LINE, LargeFileMode, refusal};
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::page::Page;
use atomos_text_editor::settings::keys;
use atomos_text_editor::source_map::SourceMap;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::{Language, LanguageId};
use sourceview5::prelude::*;

use super::{drained, fresh_settings, of_type, opened, said, session, window};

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
        Test::ignored(
            "the_large_file_thresholds_are_measured",
            "a measurement: run it with --ignored when the large-file thresholds are measured again (measurement 0202), on a build VM",
            measured,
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
/// `window` as a person opens a file.
fn opened_large(window: &Window, scratch: &Path, name: &str, contents: &[u8]) -> Page {
    opened(window, scratch, name, contents).0
}

/// Ends a test: the window closed and the preferences fresh.
fn closed_with_fresh_preferences(window: &Window) {
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
    fresh_settings();
    drained();
}

/// Requirement: a document below [`LARGE`] characters is highlighted as
/// any (M12.22). Technique: boundary value analysis, the value just below
/// the threshold. Oracle: the policy of [`LARGE`] (measurement 0202).
fn below_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE - 1).unwrap_or(usize::MAX);
    let page = opened_large(&window, scratch.path(), "below.c", &c_text(length));
    assert_eq!(
        u64::try_from(page.document().char_count()).ok(),
        Some(LARGE - 1)
    );
    ordinary(&page);
    closed_with_fresh_preferences(&window);
}

/// Requirement: a document of [`LARGE`] characters opens in the large-file
/// mode and says so in a banner (M12.22). Technique: boundary value
/// analysis, the threshold itself. Oracle: the policy of [`LARGE`]
/// (measurement 0202).
fn at_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE).unwrap_or(usize::MAX);
    let page = opened_large(&window, scratch.path(), "at.c", &c_text(length));
    assert_eq!(
        u64::try_from(page.document().char_count()).ok(),
        Some(LARGE)
    );
    in_mode(&page, LargeFileMode::Large);
    closed_with_fresh_preferences(&window);
}

/// Requirement: a document above [`LARGE`] characters opens in the
/// large-file mode (M12.22). Technique: boundary value analysis, the value
/// just above the threshold. Oracle: the policy of [`LARGE`] (measurement
/// 0202).
fn above_large() {
    let scratch = large_scratch();
    let window = mapped_window();
    let length = usize::try_from(LARGE + 1).unwrap_or(usize::MAX);
    let page = opened_large(&window, scratch.path(), "above.c", &c_text(length));
    in_mode(&page, LargeFileMode::Large);
    closed_with_fresh_preferences(&window);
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
        async move { document.load(Some(&syntax)).await }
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
    let page = page.clone();
    completed("the read again", async move { page.reload().await });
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
        async move { document.load(None).await.map(|_| ()) }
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
    assert!(document.is_partial());
    assert!(
        of_type::<gtk::Label>(&page)
            .iter()
            .any(|label| label.label() == told && revealed(label)),
        "the info bar does not say the refusal"
    );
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

<<<<<<< 0f483eae02
/// Runs the main loop until `done`, within [`STEP`], dispatching nothing
/// after: blocked in its poll, woken by the dispatch that tells of it
/// (`atomos_desktop_testkit::main_loop::waited`).
||||||| 9cf6fc58702b
/// Runs the main loop until `done`, within [`STEP`].
=======
/// Runs the main loop until `done`, within [`STEP`], and dispatches
/// nothing after: what is pending then is [`idle_after`]'s to measure.
#[track_caller]
>>>>>>> caa90019f4
fn within_step(what: &str, done: impl Fn() -> bool) {
<<<<<<< 0f483eae02
    if let Err(missed) = main_loop::waited(STEP, done) {
||||||| 9cf6fc58702b
    let within = atomos_testkit::own_time::Within::new(STEP.duration());
    let context = glib::MainContext::default();
    while !done() {
        assert!(!within.passed(), "{what} took longer than {STEP:?}'s bound");
        if !context.iteration(false) {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the main context turned, every 1 ms while idle, until it holds; the event it should wait on instead: iteration(true), its timeout a source of the remaining bound"
            )]
            std::thread::sleep(Duration::from_millis(1));
        }
=======
    if let Err(missed) = waited(STEP, done) {
>>>>>>> caa90019f4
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
<<<<<<< 0f483eae02
    // The refreshes watched are the case's window: the frames drawn in it
    // are its subject, the window run on the main loop's own timer.
    main_loop::ran_for(watched.saturating_sub(start.elapsed()));
    within_step("a frame", || !painted.borrow().is_empty());
||||||| 9cf6fc58702b
    within_step("a frame", || {
        start.elapsed() >= watched && !painted.borrow().is_empty()
    });
=======
    within_step("a frame", || {
        watched_out.get() && !painted.borrow().is_empty()
    });
>>>>>>> caa90019f4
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
                .load(None)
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
