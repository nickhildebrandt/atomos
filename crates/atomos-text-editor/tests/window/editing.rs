// SPDX-License-Identifier: GPL-3.0-or-later

//! The editing of roadmap M12.22: lines duplicated by their key, trailing
//! blanks trimmed by the context menu's command and on saving, as the
//! preference and an `.editorconfig` decide; every property of
//! `EditorConfig`'s core honoured from the file to the page and to the
//! bytes written; and documents saved to their files by themselves.

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::{completed, ran_for};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_SAVED;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::Document;
use atomos_text_editor::messages;
use atomos_text_editor::page::Page;
use atomos_text_editor::settings::{auto_save_delay, keys as setting};
use atomos_text_editor::source_view::SourceView;
use atomos_text_editor_model::settings::Source;
use sourceview5::prelude::*;

use super::{
    activate, bytes, drained, fresh_settings, opened, page, pages, respond, revealed_banners, said,
    scratch, text_of, until, window,
};

/// The tests of this part.
pub(super) fn editing_tests() -> Vec<Test> {
    vec![
        Test::new(
            "shift_ctrl_d_duplicates_the_cursor_s_line_below_it_as_one_step",
            duplicated_line,
        ),
        Test::new(
            "shift_ctrl_d_duplicates_every_selected_line_and_selects_the_copy",
            duplicated_selection,
        ),
        Test::new(
            "the_context_menu_trims_trailing_blanks_as_one_step",
            trimmed_by_command,
        ),
        Test::new(
            "trimming_on_save_follows_the_preference_and_editorconfig_overrides_it",
            trimmed_on_save,
        ),
        Test::new(
            "editorconfig_s_line_ends_and_character_sets_are_the_bytes_written",
            written_as_configured,
        ),
        Test::new(
            "without_the_discovery_of_settings_an_editorconfig_decides_no_line_ends_nor_mark",
            undiscovered_line_ends,
        ),
        Test::new(
            "every_indentation_margin_and_final_newline_of_editorconfig_reaches_the_page",
            configured_page,
        ),
        Test::new(
            "a_document_saves_itself_a_pause_after_an_edit_where_autosave_is_on",
            autosaved,
        ),
        Test::new(
            "a_document_saves_itself_when_its_window_loses_the_focus",
            autosaved_on_focus_loss,
        ),
        Test::new(
            "a_save_due_follows_its_page_into_a_new_window",
            autosave_moved,
        ),
        Test::new(
            "without_autosave_an_edited_document_is_not_written",
            not_autosaved,
        ),
        Test::new(
            "a_failed_autosave_is_said_once_and_ends_autosave_for_the_document",
            autosave_failed,
        ),
        Test::new(
            "a_latin1_file_keeps_every_byte_through_an_edit_and_a_save",
            latin1_kept,
        ),
        Test::new(
            "a_save_by_itself_trims_all_but_the_lines_the_cursor_occupies_as_one_step",
            autosave_trims_beside_the_cursor,
        ),
        Test::new(
            "a_save_by_itself_spares_the_lines_a_selection_spans",
            autosave_trims_beside_the_selection,
        ),
        Test::new(
            "a_save_by_itself_never_writes_over_a_file_another_program_changed",
            autosave_refused_over_change,
        ),
        Test::new(
            "a_restored_draft_is_not_saved_by_itself_until_the_person_decides",
            autosave_not_over_restored,
        ),
        Test::new(
            "a_file_the_person_may_not_write_is_not_saved_by_itself",
            autosave_not_read_only,
        ),
        Test::new(
            "a_text_whose_bytes_are_shown_as_codes_is_not_saved_by_itself",
            autosave_not_over_codes,
        ),
        Test::new(
            "an_open_question_about_the_changes_holds_the_save_by_itself",
            autosave_held_by_question,
        ),
    ]
}

/// Activates the view's own binding of `key`, written as the key table
/// writes it: the shortcut its class binds, found among the view's
/// controllers, as GTK finds it for the key pressed.
fn pressed(view: &SourceView, key: &str) {
    let (keyval, modifiers) =
        gtk::accelerator_parse(key).unwrap_or_else(|| panic!("{key} is no accelerator"));
    let controllers = view.observe_controllers();
    let shortcut = (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .flat_map(|controller| {
            (0..controller.n_items())
                .filter_map(|index| controller.item(index))
                .filter_map(|item| item.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .find(|shortcut| {
            shortcut
                .trigger()
                .and_then(|trigger| trigger.downcast::<gtk::KeyvalTrigger>().ok())
                .is_some_and(|trigger| {
                    trigger.keyval() == keyval && trigger.modifiers() == modifiers
                })
        })
        .unwrap_or_else(|| panic!("the view binds no {key}"));
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("{key} carries no action"));
    assert!(
        action.activate(
            gtk::ShortcutActionFlags::empty(),
            view,
            shortcut.arguments().as_ref()
        ),
        "{key} acted on nothing"
    );
    drained();
}

/// The selection as lines and columns, the cursor first.
fn selection(document: &Document) -> ((i32, i32), (i32, i32)) {
    let place = |mark: &gtk::TextMark| {
        let iter = document.iter_at_mark(mark);
        (iter.line(), iter.line_offset())
    };
    (
        place(&document.get_insert()),
        place(&document.selection_bound()),
    )
}

/// Selects from line and column `insert` to `bound`.
fn select(document: &Document, insert: (i32, i32), bound: (i32, i32)) {
    let at = |(line, column): (i32, i32)| {
        document
            .iter_at_line_offset(line, column)
            .unwrap_or_else(|| panic!("no {line}:{column}"))
    };
    document.select_range(&at(insert), &at(bound));
}

/// Saves `document` to its file by hand and waits for the save; whether it
/// succeeded.
fn saved(document: &Document) -> Result<(), glib::Error> {
    let saving = document.clone();
    completed("the save", async move { saving.save(None).await })
}

/// Counts the reads and saves `document` begins from now on: a save by
/// itself is no draft's write, which marks nothing busy.
fn begun(document: &Document) -> Rc<Cell<u32>> {
    let count = Rc::new(Cell::new(0_u32));
    let counting = count.clone();
    document.connect_busy_notify(move |document| {
        if document.busy() {
            counting.set(counting.get() + 1);
        }
    });
    count
}

/// Requirement: M12.22, Shift+Ctrl+D duplicates the cursor's line below
/// it, the cursor moving onto the copy at its column, as one step to undo;
/// the last line, which has no line end, too. Technique: state-based
/// testing through the view's own key binding, boundary values of a first
/// and a last line. Oracle: the text and the cursor's line and column
/// worked out by hand, and the text before after one undo.
fn duplicated_line() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    document.set_text("one\ntwo\nthree");
    select(&document, (1, 2), (1, 2));
    pressed(&view, "<Shift><Control>d");
    assert_eq!(text_of(&document), "one\ntwo\ntwo\nthree");
    assert_eq!(selection(&document), ((2, 2), (2, 2)), "on the copy");
    document.undo();
    drained();
    assert_eq!(text_of(&document), "one\ntwo\nthree", "one step to undo");
    select(&document, (2, 5), (2, 5));
    pressed(&view, "<Control><Alt>d");
    assert_eq!(text_of(&document), "one\ntwo\nthree\nthree");
    assert_eq!(selection(&document), ((3, 5), (3, 5)), "the last line");
    document.set_modified(false);
    window.destroy();
}

/// Requirement: M12.22, Shift+Ctrl+D duplicates every line a selection
/// touches, one it reaches only the start of left out, and selects the
/// copy as the lines were selected. Technique: equivalence partitioning
/// of selections -- forwards across lines, backwards ending at a line's
/// first column. Oracle: the text and the selection worked out by hand.
fn duplicated_selection() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    document.set_text("a1\nb2\nc3\nd4");
    select(&document, (1, 1), (2, 1));
    pressed(&view, "<Shift><Control>d");
    assert_eq!(text_of(&document), "a1\nb2\nc3\nb2\nc3\nd4");
    assert_eq!(selection(&document), ((3, 1), (4, 1)));
    document.set_text("a1\nb2\nc3\nd4");
    select(&document, (2, 0), (0, 0));
    pressed(&view, "<Shift><Control>d");
    assert_eq!(
        text_of(&document),
        "a1\nb2\na1\nb2\nc3\nd4",
        "a line reached at its start is not taken"
    );
    assert_eq!(selection(&document), ((4, 0), (2, 0)));
    document.set_modified(false);
    window.destroy();
}

/// Requirement: M12.22, the text view's context menu has "Trim Trailing
/// Whitespace", which takes the spaces and tabs every line ends in as one
/// step to undo and keeps the cursor. Technique: state-based testing of
/// the menu's model and its action. Oracle: the menu's item and action
/// read back; the text and cursor worked out by hand -- an empty line, a
/// boundary, kept as it is; the text before after one undo.
fn trimmed_by_command() {
    let window = window();
    let page = page(&window);
    let view = page.view();
    let document = page.document();
    let menu = view
        .extra_menu()
        .unwrap_or_else(|| panic!("the view's context menu has no items of the editor's"));
    let action = menu
        .item_attribute_value(0, "action", Some(glib::VariantTy::STRING))
        .and_then(|value| value.get::<String>());
    assert_eq!(action.as_deref(), Some("buffer.trim-trailing-whitespace"));
    let label = menu
        .item_attribute_value(0, "label", Some(glib::VariantTy::STRING))
        .and_then(|value| value.get::<String>());
    assert_eq!(
        label.as_deref(),
        Some(messages::translated(messages::TRIM_TRAILING_WHITESPACE.message()).as_str())
    );
    // The items are those the translations test holds to having no access
    // key (R9.5): `messages::CONTEXT_MENU`, in its order.
    let labels: Vec<Option<String>> = (0..menu.n_items())
        .map(|index| {
            menu.item_attribute_value(index, "label", Some(glib::VariantTy::STRING))
                .and_then(|value| value.get::<String>())
        })
        .collect();
    let declared: Vec<Option<String>> = messages::CONTEXT_MENU
        .into_iter()
        .map(|message| Some(messages::translated(message)))
        .collect();
    assert_eq!(labels, declared);
    let before = "keep  \nfirst\t \n\n  inner  space\n\u{a0}\nlast  ";
    document.set_text(before);
    select(&document, (1, 2), (1, 2));
    activate(&view, "buffer.trim-trailing-whitespace");
    assert_eq!(
        text_of(&document),
        "keep\nfirst\n\n  inner  space\n\u{a0}\nlast"
    );
    assert_eq!(selection(&document), ((1, 2), (1, 2)), "the cursor kept");
    document.undo();
    drained();
    assert_eq!(text_of(&document), before, "one step to undo");
    select(&document, (0, 5), (0, 5));
    activate(&view, "buffer.trim-trailing-whitespace");
    assert_eq!(
        selection(&document),
        ((0, 4), (0, 4)),
        "a cursor among the blanks goes to the line's new end"
    );
    document.set_modified(false);
    window.destroy();
}

/// Requirement: M12.22 and Q13, trimming on save is off by default, the
/// preference turns it on, and an `.editorconfig`'s
/// `trim_trailing_whitespace` overrides the preference for its files, a
/// draft keeping the text as typed. Technique: decision table over the
/// preference and the `.editorconfig`'s value (none, true, false).
/// Oracle: the bytes of the file written, and the page's source of the
/// setting.
fn trimmed_on_save() {
    let typed = b"markdown  \nbreak\t\n";
    // The preference, the .editorconfig's value, and whether the file
    // written is trimmed.
    let rows = [
        (false, None, false),
        (true, None, true),
        (false, Some(true), true),
        (true, Some(false), false),
    ];
    for (preference, configured, trimmed) in rows {
        let scratch = scratch();
        if let Some(value) = configured {
            std::fs::write(
                scratch.path().join(".editorconfig"),
                format!("root = true\n[*]\ntrim_trailing_whitespace = {value}\n"),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        // The application's start resets the preferences: they are set
        // once its window is there.
        let window = window();
        fresh_settings()
            .set_boolean(setting::TRIM_TRAILING_WHITESPACE, preference)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let (page, _) = opened(&window, scratch.path(), "notes.md", typed);
        let page_settings = page.page_settings();
        let source = if configured.is_some() {
            Source::EditorConfig
        } else {
            Source::Preferences
        };
        until("the trimming's setting answered", || {
            page_settings.source("trim-trailing-whitespace") == Some(source)
                && page_settings.property::<bool>("trim-trailing-whitespace") == trimmed
        });
        let document = page.document();
        document.insert_at_cursor("x");
        saved(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
        let expected: &[u8] = if trimmed {
            b"xmarkdown\nbreak\n"
        } else {
            b"xmarkdown  \nbreak\t\n"
        };
        assert_eq!(
            bytes(&scratch.path().join("notes.md")),
            expected,
            "preference {preference}, .editorconfig {configured:?}"
        );
        // What the person chooses for the page comes before both.
        page_settings.set_property("trim-trailing-whitespace", !trimmed);
        assert_eq!(
            page_settings.source("trim-trailing-whitespace"),
            Some(Source::Page)
        );
        assert_eq!(document.trim_trailing_whitespace(), !trimmed);
        window.destroy();
    }
    fresh_settings();
}

/// Opens `configured.txt` with `contents` in `directory`, made with an
/// `.editorconfig` that applies `pairs` to every file.
fn configured_file(
    window: &atomos_text_editor::window::Window,
    directory: &Path,
    pairs: &str,
    contents: &[u8],
) -> Page {
    std::fs::create_dir_all(directory).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        directory.join(".editorconfig"),
        format!("root = true\n[*]\n{pairs}\n"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    opened(window, directory, "configured.txt", contents).0
}

/// [`configured_file`], once its `.editorconfig` is read: the page's
/// source of `property` is `EditorConfig`.
fn configured(
    window: &atomos_text_editor::window::Window,
    directory: &Path,
    pairs: &str,
    contents: &[u8],
    property: &str,
) -> Page {
    let page = configured_file(window, directory, pairs, contents);
    let page_settings = page.page_settings();
    until("the .editorconfig read", || {
        page_settings.source(property) == Some(Source::EditorConfig)
    });
    page
}

/// Requirement: M12.22, `EditorConfig` in full: `end_of_line` and `charset`
/// decide the bytes a document is written with, for every value the
/// specification names, a byte order mark among them. Technique:
/// equivalence partitioning over the specification's values, one row each,
/// each differing from what the file was read with, a character beyond
/// ASCII in every text. Oracle: the bytes of the file read back, written
/// out by hand in each encoding.
fn written_as_configured() {
    let scratch = scratch();
    let window = window();
    let (lf, cr, crlf) = (
        sourceview5::NewlineType::Lf,
        sourceview5::NewlineType::Cr,
        sourceview5::NewlineType::CrLf,
    );
    // The pairs, the file read, the line ends and the character set the
    // document is then written with, and the bytes written once an x is
    // typed at its end.
    let rows: [(&str, &[u8], _, &str, &[u8]); 10] = [
        (
            "end_of_line = crlf",
            b"a\nb\n",
            crlf,
            "UTF-8",
            b"a\r\nbx\r\n",
        ),
        ("end_of_line = cr", b"a\nb\n", cr, "UTF-8", b"a\rbx\r"),
        ("end_of_line = lf", b"a\r\nb\r\n", lf, "UTF-8", b"a\nbx\n"),
        (
            "charset = latin1",
            "caf\u{e9}\n".as_bytes(),
            lf,
            "ISO-8859-1",
            b"caf\xe9x\n",
        ),
        (
            "charset = utf-8",
            b"\xff\xfe\xe9\x00\n\x00",
            lf,
            "UTF-8",
            "\u{e9}x\n".as_bytes(),
        ),
        (
            "charset = utf-16le",
            "\u{e9}\n".as_bytes(),
            lf,
            "UTF-16LE",
            b"\xe9\x00x\x00\n\x00",
        ),
        (
            "charset = utf-16be",
            "\u{e9}\n".as_bytes(),
            lf,
            "UTF-16BE",
            b"\x00\xe9\x00x\x00\n",
        ),
        (
            "charset = utf-8-bom",
            "caf\u{e9}\n".as_bytes(),
            lf,
            "UTF-8",
            "\u{feff}caf\u{e9}x\n".as_bytes(),
        ),
        (
            "charset = utf-8",
            "\u{feff}caf\u{e9}\n".as_bytes(),
            lf,
            "UTF-8",
            "caf\u{e9}x\n".as_bytes(),
        ),
        (
            "end_of_line = crlf\ncharset = latin1",
            "caf\u{e9}\n".as_bytes(),
            crlf,
            "ISO-8859-1",
            b"caf\xe9x\r\n",
        ),
    ];
    for (index, (pairs, contents, newline, charset, written)) in rows.into_iter().enumerate() {
        let directory = scratch.path().join(index.to_string());
        // The tab width tells that the file was read: the line ends and the
        // character set are set from the same reading.
        let pairs = format!("{pairs}\ntab_width = 3");
        let page = configured(&window, &directory, &pairs, contents, "tab-width");
        let document = page.document();
        assert_eq!(
            (document.newline_type(), document.charset().as_str()),
            (newline, charset),
            "{pairs}"
        );
        document.place_cursor(&document.end_iter());
        document.insert_at_cursor("x");
        saved(&document).unwrap_or_else(|error| panic!("{pairs}: {}", said(&error)));
        assert_eq!(bytes(&directory.join("configured.txt")), written, "{pairs}");
    }
    window.destroy();
}

/// Requirement: M12.22 with upstream's `discover-settings`: without the
/// discovery of settings an `.editorconfig` decides nothing, the line ends
/// and the byte order mark among the rest. Technique: state-based testing,
/// the preference turned off after the file decided the line ends and the
/// mark, and the document read again. Oracle: the document's line ends and
/// the bytes written, the file's own, without the mark `utf-8-bom` asked.
fn undiscovered_line_ends() {
    let scratch = scratch();
    let window = window();
    let (lf, crlf) = (sourceview5::NewlineType::Lf, sourceview5::NewlineType::CrLf);
    let directory = scratch.path().join("undiscovered");
    let page = configured(
        &window,
        &directory,
        "end_of_line = crlf\ncharset = utf-8-bom\ntab_width = 3",
        b"a\n",
        "tab-width",
    );
    let document = page.document();
    assert_eq!(document.newline_type(), crlf);
    fresh_settings()
        .set_boolean(setting::DISCOVER_SETTINGS, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Read again as a first read is, the text having nothing to lose:
    // Reload is offered only while the file changed on disk.
    let reading = document.clone();
    completed("the file read again", async move {
        reading
            .reload(super::pages::consented(&reading), None)
            .await
            .map(|_| ())
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the line ends of the file", || {
        !document.busy() && document.newline_type() == lf
    });
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("x");
    saved(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(bytes(&directory.join("configured.txt")), b"ax\n");
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, `EditorConfig` in full: `indent_style`,
/// `indent_size`, `tab_width`, `max_line_length` and
/// `insert_final_newline` reach the view and the file, for every kind of
/// value the specification names. Technique: equivalence partitioning
/// over each property's values -- `tab` and `space`; a number and `tab`; a
/// number; a number and `off`; `true` and `false`. Oracle: the view's own
/// properties, and the bytes written for the final newline.
fn configured_page() {
    let scratch = scratch();
    let window = window();
    let directory = |name: &str| scratch.path().join(name);
    let page = configured(
        &window,
        &directory("space"),
        "indent_style = space\nindent_size = 3",
        b"text\n",
        "insert-spaces-instead-of-tabs",
    );
    let view = page.view();
    assert!(view.is_insert_spaces_instead_of_tabs());
    assert_eq!(view.indent_width(), 3);
    assert_eq!(view.tab_width(), 3, "a tab as wide as the indentation");
    let page = configured(
        &window,
        &directory("tab"),
        "indent_style = tab\ntab_width = 5",
        b"text\n",
        "insert-spaces-instead-of-tabs",
    );
    let view = page.view();
    assert!(!view.is_insert_spaces_instead_of_tabs());
    assert_eq!(view.tab_width(), 5);
    assert_eq!(view.indent_width(), 5, "indent_size = tab: the tab's");
    let page = configured(
        &window,
        &directory("margin"),
        "max_line_length = 72",
        b"text\n",
        "right-margin-position",
    );
    assert_eq!(page.view().right_margin_position(), 72);
    let page = configured(
        &window,
        &directory("off"),
        "max_line_length = off\ntab_width = 6",
        b"text\n",
        "tab-width",
    );
    let page_settings = page.page_settings();
    assert_eq!(
        page_settings.source("right-margin-position"),
        Some(Source::Preferences),
        "off is no margin"
    );
    assert_eq!(page.view().right_margin_position(), 80, "the preference's");
    for (name, value, written) in [
        ("final", "true", b"xtext\n" as &[u8]),
        ("no-final", "false", b"xtext"),
    ] {
        let page = configured(
            &window,
            &directory(name),
            &format!("insert_final_newline = {value}"),
            b"text",
            "implicit-trailing-newline",
        );
        let document = page.document();
        document.place_cursor(&document.start_iter());
        document.insert_at_cursor("x");
        saved(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            bytes(&directory(name).join("configured.txt")),
            written,
            "insert_final_newline = {value}"
        );
    }
    window.destroy();
}

/// The seconds of the pause the tests that turn autosave on give it: the
/// least `auto-save-delay` takes, so that they wait no longer than they
/// must.
const PAUSE_SECONDS: u32 = 1;

/// Turns autosave on or off, its pause [`PAUSE_SECONDS`].
pub(super) fn autosave(on: bool) -> gio::Settings {
    let settings = fresh_settings();
    settings
        .set_boolean(setting::AUTOSAVE, on)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_uint(setting::AUTO_SAVE_DELAY, PAUSE_SECONDS)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(pause().as_secs(), u64::from(PAUSE_SECONDS));
    settings
}

/// The pause a document's text rests before it saves itself, as the
/// settings now say (`auto-save-delay`).
fn pause() -> Duration {
    auto_save_delay(&gio::Settings::new(
        atomos_text_editor::settings::SCHEMA.word(),
    ))
}

/// Requirement: M12.22, with "Save Automatically" on a document that has a
/// file is saved a pause after its last edit, each edit starting the pause
/// again, the delay its drafts are written within (`auto-save-delay`,
/// review finding 6 of 2026-12-22; `keeping`); a page closed with
/// a save due saves nothing. Technique: state-based testing on the main
/// loop, a lower bound on the wait (§5d rule 45: load only lengthens it),
/// the pause set to 4 s -- above the tests' own and the default's 2 s, so
/// that only the setting explains it. Oracle: the bytes of the file read
/// back, written no earlier than the pause after the last edit; the
/// document no longer modified; no save begun after the close.
fn autosaved() {
    let scratch = scratch();
    let window = window();
    let settings = autosave(true);
    settings
        .set_uint(setting::AUTO_SAVE_DELAY, 4)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let pause = auto_save_delay(&settings);
    assert_eq!(pause.as_secs(), 4);
    let (page, _) = opened(&window, scratch.path(), "saved.txt", b"one\n");
    let document = page.document();
    let path = scratch.path().join("saved.txt");
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("\ntwo");
    // A second edit half a pause later starts the pause again: the save
    // comes a pause after it, not after the first.
    ran_for(pause / 2);
    let edited = Instant::now();
    document.insert_at_cursor(" ");
    until("the document saving itself", || {
        bytes(&path) == b"one\ntwo \n" && !document.is_modified() && !document.busy()
    });
    assert!(edited.elapsed() >= pause, "saved before the pause ended");
    // A page closed with a save due makes it no more: its changes may be
    // those the person chose to discard.
    let saves = begun(&document);
    document.insert_at_cursor("three");
    window.destroy();
    let closed = Instant::now();
    ran_for((pause + pause).saturating_sub(closed.elapsed()));
    assert_eq!(bytes(&path), b"one\ntwo \n");
    assert_eq!(saves.get(), 0);
    fresh_settings();
}

/// Requirement: M12.22, a save by itself that is due when its page moves
/// into a new window is made there, a pause after the edit. Technique:
/// state-based testing through the window's own action. Oracle: the page
/// in the new window, and the bytes of the file read back.
fn autosave_moved() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let (page, _) = opened(&window, scratch.path(), "moved.txt", b"one\n");
    // A window of one page moves none: a draft beside it, the file's page
    // shown again.
    super::windows().new_draft(&window);
    drained();
    window
        .tab_view()
        .set_selected_page(&window.tab_view().page(&page));
    drained();
    let document = page.document();
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("\ntwo");
    activate(&window, "page.move-to-new-window");
    until("the page in a window of its own", || {
        page.root()
            .is_some_and(|root| root != *window.upcast_ref::<gtk::Root>())
    });
    until("the document saving itself", || {
        bytes(&scratch.path().join("moved.txt")) == b"one\ntwo\n" && !document.busy()
    });
    for other in super::windows().list() {
        other.destroy();
    }
    fresh_settings();
}

/// Requirement: M12.22, a document that has a save due saves it at once
/// when its window loses the focus. Technique: state-based testing; the
/// headless compositor gives no window the keyboard focus, so the window's
/// `is-active` is told as GTK tells it when the focus leaves, the window
/// inactive. Oracle: the bytes of the file read back, and the save begun
/// before the pause after the edit had passed -- the notification and the
/// edit follow each other without the main loop run between them; no save
/// begun when the focus leaves again with none due.
fn autosaved_on_focus_loss() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let (page, _) = opened(&window, scratch.path(), "focus.txt", b"one\n");
    let document = page.document();
    let began: Rc<Cell<Option<Instant>>> = Rc::default();
    let beginning = began.clone();
    document.connect_busy_notify(move |document| {
        if document.busy() && beginning.get().is_none() {
            beginning.set(Some(Instant::now()));
        }
    });
    document.place_cursor(&document.end_iter());
    let edited = Instant::now();
    document.insert_at_cursor("\ntwo");
    assert!(!window.is_active(), "no window has the focus");
    window.notify("is-active");
    until("the document saving itself", || {
        bytes(&scratch.path().join("focus.txt")) == b"one\ntwo\n" && !document.busy()
    });
    let began = began
        .get()
        .unwrap_or_else(|| panic!("the document was saved without being busy"));
    assert!(
        began.duration_since(edited) < pause(),
        "saved once the pause had passed, not when the focus left"
    );
    // The focus leaving with no save due saves nothing.
    let saves = begun(&document);
    window.notify("is-active");
    drained();
    assert_eq!(saves.get(), 0);
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, "Save Automatically" is off by default, and then
/// an edited document is not written. Technique: state-based testing, the
/// main loop run past the pause. Oracle: the preference's default read
/// back, and the bytes of the file unchanged after the pause.
fn not_autosaved() {
    let scratch = scratch();
    let settings = fresh_settings();
    assert!(!settings.boolean(setting::AUTOSAVE), "off by default");
    let pause = auto_save_delay(&settings);
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "kept.txt", b"one\n");
    let document = page.document();
    document.insert_at_cursor("x");
    let edited = Instant::now();
    ran_for((pause + pause).saturating_sub(edited.elapsed()));
    assert_eq!(bytes(&scratch.path().join("kept.txt")), b"one\n");
    assert!(document.is_modified());
    document.set_modified(false);
    window.destroy();
}

/// Requirement: M12.22, a save by itself that fails is said once in a
/// banner, and the document then saves itself no more until a save by
/// hand succeeds, which takes the banner away; the journal holds it once,
/// as a warning, naming neither the document nor its folder (REQ-SEC-250).
/// Technique: fault injection -- the file and its directory
/// made read-only -- then state-based testing of the edits after. Oracle:
/// the banner's title read back, the count of the document's saves, the
/// journal's entries, and the bytes of the file.
fn autosave_failed() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let directory = scratch.path().join("locked");
    std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (page, _) = opened(&window, &directory, "locked.txt", b"one\n");
    let path = directory.join("locked.txt");
    let mode = |path: &Path, mode: u32| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the folder and file this test made, closed to provoke"
        )]
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    mode(&path, 0o444);
    mode(&directory, 0o555);
    let document = page.document();
    let saves = begun(&document);
    document.insert_at_cursor("x");
    until("the failure said", || revealed_banners(&page).len() == 1);
    let title = revealed_banners(&page).remove(0);
    assert!(
        title.starts_with("\u{201c}locked.txt\u{201d} could not be saved automatically"),
        "{title}"
    );
    assert_eq!(saves.get(), 1);
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_SAVED));
    assert_eq!(failure.priority, Priority::Warning);
    // The window names the document; the journal never does, nor its
    // folder (CONTRIBUTING §12d, REQ-SEC-250).
    assert!(
        failure
            .text
            .starts_with("a document could not be saved by itself: ")
            && !failure.text.contains("locked"),
        "{}",
        failure.text
    );
    document.insert_at_cursor("y");
    let edited = Instant::now();
    ran_for((pause() + pause()).saturating_sub(edited.elapsed()));
    assert_eq!(saves.get(), 1, "no second save by itself");
    assert_eq!(revealed_banners(&page), vec![title], "said once");
    assert_eq!(
        journal::count(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_SAVED)),
        1,
        "said once to the journal"
    );
    mode(&directory, 0o755);
    mode(&path, 0o644);
    activate(&page, "page.save");
    until("the save by hand", || {
        !document.is_modified() && !document.busy()
    });
    assert_eq!(bytes(&path), b"xyone\n");
    assert!(revealed_banners(&page).is_empty(), "the banner gone");
    document.insert_at_cursor("z");
    until("the document saving itself again", || {
        bytes(&path) == b"xyzone\n"
    });
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, `EditorConfig`'s `charset = latin1` keeps a Latin-1
/// file's bytes: the eight bytes ISO 8859-15 reads otherwise (`A4 A6 A8 B4
/// B8 BC BD BE`) are written back as they were after an edit elsewhere in
/// the text, whether the file was read in the legacy set of the person's
/// language, Windows-1252, or in ISO 8859-1, the last resort; a file in
/// UTF-16, which its byte order mark names, is not read as Latin-1.
/// Technique: equivalence partitioning of the readings -- the eight bytes
/// alone, which Windows-1252 reads, and with 0x81, which it does not (the
/// WHATWG index leaves 0x81 to a control code, glibc's iconv to none); and
/// a UTF-16 text; and a file read again in a set the person chose, which
/// stands. Oracle: the bytes of the file read back, the file's own with
/// the edit's byte, and the characters ISO 8859-1 gives those bytes; the
/// UTF-16 text as Python's codec writes it; KOI8-R's 0xE9, U+0418 (RFC
/// 1489).
fn latin1_kept() {
    let scratch = scratch();
    let window = window();
    let eight = b"\xa4\xa6\xa8\xb4\xb8\xbc\xbd\xbe";
    let long = [eight as &[u8], b"\r\nsecond line\r\nthird\r\n"].concat();
    let short = [eight as &[u8], b"\x81\n"].concat();
    for (name, contents) in [("long", long), ("short", short)] {
        let directory = scratch.path().join(name);
        let page = configured(
            &window,
            &directory,
            "charset = latin1\ntab_width = 3",
            &contents,
            "tab-width",
        );
        let document = page.document();
        until("the file read as ISO 8859-1", || {
            !document.busy()
                && document.charset() == "ISO-8859-1"
                && text_of(&document)
                    .starts_with("\u{a4}\u{a6}\u{a8}\u{b4}\u{b8}\u{bc}\u{bd}\u{be}")
        });
        assert!(!document.is_modified(), "{name}: read, not edited");
        document.place_cursor(&document.end_iter());
        document.insert_at_cursor("x");
        saved(&document).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let newline = if name == "long" { &b"\r\n"[..] } else { b"\n" };
        let expected = [&contents[..contents.len() - newline.len()], b"x", newline].concat();
        assert_eq!(bytes(&directory.join("configured.txt")), expected, "{name}");
    }
    let page = configured(
        &window,
        &scratch.path().join("utf16"),
        "charset = latin1\ntab_width = 3",
        b"\xff\xfeh\x00i\x00",
        "tab-width",
    );
    let document = page.document();
    until("the UTF-16 file read", || !document.busy());
    drained();
    assert_eq!(text_of(&document), "hi", "a UTF-16 file read as Latin-1");
    // A legacy set the person chose stands over `charset = latin1`.
    let latin = configured(
        &window,
        &scratch.path().join("chosen"),
        "charset = latin1\ntab_width = 3",
        b"\xe9t\xe9\n",
        "tab-width",
    )
    .document();
    until("the file read as ISO 8859-1", || {
        !latin.busy() && latin.charset() == "ISO-8859-1"
    });
    let consent = Consent::unchanged(&latin).unwrap_or_else(|| panic!("changed"));
    let reading = latin.clone();
    completed("the read in KOI8-R", async move {
        reading.reload(consent, Some("KOI8-R")).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    until("the reads settled", || !latin.busy());
    // KOI8-R's 0xE9 is U+0418; read again as Latin-1 it would be U+00E9.
    assert_eq!(
        text_of(&latin),
        "\u{418}t\u{418}",
        "the person's choice undone"
    );
    window.destroy();
}

/// Requirement: M12.22 and the coordinator's decision of 2026-12-22 on
/// review decision 4: with `trim_trailing_whitespace`, a save by itself
/// trims every line but the cursor's, the cursor standing among its line's
/// blanks, as one step to undo that moves no cursor, and puts no byte
/// order mark; a save by hand trims every line and puts the mark.
/// Technique: state-based testing through autosave's pause, the undo
/// history read after the save by itself. Oracle: the bytes of the file
/// read back after each save; the text and the cursor's place read back;
/// the text after one undo, the trim's alone taken back.
fn autosave_trims_beside_the_cursor() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let directory = scratch.path().join("trimmed");
    let page = configured(
        &window,
        &directory,
        "charset = utf-8-bom\ntrim_trailing_whitespace = true",
        b"one  \ntwo  \nthree  \n",
        "trim-trailing-whitespace",
    );
    let document = page.document();
    let path = directory.join("configured.txt");
    let saves = begun(&document);
    // The cursor among the blanks of the second line, one more typed there.
    let mut among = document
        .iter_at_line_offset(1, 4)
        .unwrap_or_else(|| panic!("no line 2"));
    document.place_cursor(&among);
    document.insert(&mut among, " ");
    document.place_cursor(&among);
    assert_eq!(
        pages::cursor_of(&document),
        (2, Some(6)),
        "counted from one"
    );
    until("the document saving itself", || {
        saves.get() == 1 && !document.busy() && !document.is_modified()
    });
    assert_eq!(
        bytes(&path),
        b"one\ntwo   \nthree\n",
        "the cursor's line spared"
    );
    assert_eq!(text_of(&document), "one\ntwo   \nthree");
    assert_eq!(
        pages::cursor_of(&document),
        (2, Some(6)),
        "the cursor where it stood"
    );
    document.undo();
    assert_eq!(
        text_of(&document),
        "one  \ntwo   \nthree  ",
        "the trim one step, taken back whole"
    );
    activate(&page, "page.save");
    until("the save by hand", || {
        saves.get() >= 2 && !document.busy() && !document.is_modified()
    });
    assert_eq!(bytes(&path), "\u{feff}one\ntwo\nthree\n".as_bytes());
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22 and the coordinator's decision of 2026-12-22, a save
/// by itself spares every line a selection spans, the line its end stands
/// at the start of too, and trims the others; the selection stays as it
/// was. Technique: boundary value analysis at a selection's end in the
/// first column of a line. Oracle: the bytes of the file read back, and
/// the selection's ends read back.
fn autosave_trims_beside_the_selection() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let directory = scratch.path().join("selected");
    let page = configured(
        &window,
        &directory,
        "trim_trailing_whitespace = true",
        b"a  \nb  \nc  \nd  \n",
        "trim-trailing-whitespace",
    );
    let document = page.document();
    let path = directory.join("configured.txt");
    let saves = begun(&document);
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("\ne  ");
    let at = |line: i32, offset: i32| {
        document
            .iter_at_line_offset(line, offset)
            .unwrap_or_else(|| panic!("no place {line}:{offset}"))
    };
    document.select_range(&at(1, 1), &at(3, 0));
    until("the document saving itself", || {
        saves.get() == 1 && !document.busy() && !document.is_modified()
    });
    assert_eq!(bytes(&path), b"a\nb  \nc  \nd  \ne\n");
    let (insert, bound) = (
        document.iter_at_mark(&document.get_insert()),
        document.iter_at_mark(&document.selection_bound()),
    );
    assert_eq!((insert.line(), insert.line_offset()), (1, 1));
    assert_eq!((bound.line(), bound.line_offset()), (3, 0));
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, review decision 1: a save by itself never writes
/// over a file another program changed, even before the watch has told the
/// document; the info bar asks the person instead, without the banner of a
/// failure, and once they answered it the document saves itself again.
/// Technique: fault injection -- the file written behind the editor's back
/// and the save made at once, as the focus leaves, the main loop not run
/// between, so that the watch's query cannot answer first (a query answered
/// while the save runs is dropped). Oracle: the bytes of the file, the
/// other program's; the save begun; the info bar's state and the banners
/// read back; the bytes after the file was read again and edited.
fn autosave_refused_over_change() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let (page, _) = opened(&window, scratch.path(), "shared.txt", b"one\n");
    let document = page.document();
    let path = scratch.path().join("shared.txt");
    let saves = begun(&document);
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("\nmine");
    std::fs::write(&path, b"theirs\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!document.externally_modified(), "the watch told it first");
    window.notify("is-active");
    until("the save by itself refused", || {
        saves.get() == 1 && !document.busy() && document.externally_modified()
    });
    assert_eq!(
        bytes(&path),
        b"theirs\n",
        "written over the other program's"
    );
    assert_eq!(pages::info_shown(&page).as_deref(), Some("changed"));
    assert!(revealed_banners(&page).is_empty(), "said as a failure");
    assert!(document.is_modified(), "the person's text kept");
    // The person answers the info bar: the file read again.
    activate(&page, "page.discard-changes");
    respond(&question(&window), "_Discard");
    until("the file read again", || {
        text_of(&document) == "theirs" && !document.is_modified() && !document.busy()
    });
    document.place_cursor(&document.start_iter());
    document.insert_at_cursor("x");
    until("the document saving itself again", || {
        bytes(&path) == b"xtheirs\n" && !document.busy()
    });
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, review decision 2: a draft restored over its file
/// is not saved over it by itself until the person decides; once they saved
/// it by hand, the document saves itself again. Technique: state-based
/// testing, a draft restored as the session restores it, edited, the main
/// loop run past the pause. Oracle: the bytes of the file, unchanged, and
/// the count of saves begun; the bytes after the save by hand and an edit.
fn autosave_not_over_restored() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let path = scratch.path().join("kept.txt");
    std::fs::write(&path, b"on disk\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let id = pages::draft_of(&drafts, "draft text\n");
    let window = window();
    autosave(true);
    let document = Document::restored(
        &drafts,
        &id,
        Some(&gio::File::for_path(&path)),
        crate::file_stamp(&path),
    );
    let page = pages::added(&window, &document);
    pages::loaded(&document);
    assert!(document.was_restored());
    let saves = begun(&document);
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("!");
    let edited = Instant::now();
    ran_for((pause() + pause()).saturating_sub(edited.elapsed()));
    assert_eq!(
        bytes(&path),
        b"on disk\n",
        "the restored draft saved over the file"
    );
    assert_eq!(saves.get(), 0);
    activate(&page, "page.save");
    until("the save by hand", || {
        bytes(&path) == b"draft text!\n" && !document.busy()
    });
    document.insert_at_cursor("?");
    until("the document saving itself", || {
        bytes(&path) == b"draft text!?\n" && !document.busy()
    });
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22, review decision 2, as atomos keeps it since it
/// writes nothing as the administrator: a file the person may not write is
/// never saved by itself. Technique: equivalence partitioning, a document
/// of a file of mode 0444 beside one of a writable file, both changed
/// alike. Oracle: the writable one's file written a pause after its edit;
/// no save begun for the other, which `access(2)` says is not writable,
/// which stays modified, and no failure said.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn autosave_not_read_only() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let window = window();
    autosave(true);
    let local = scratch.path().join("local.txt");
    let control = Document::for_file(&drafts, &gio::File::for_path(&local));
    pages::added(&window, &control);
    control.set_text("local");
    until("the local document saving itself", || {
        local.exists() && bytes(&local) == b"local\n" && !control.busy()
    });
    let held = scratch.path().join("held.txt");
    std::fs::write(&held, "held\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let unwritable = atomos_syscall::fs::accessat(
        atomos_syscall::fs::CWD,
        held.as_path(),
        atomos_syscall::fs::Access::WRITE_OK,
        atomos_syscall::fs::AtFlags::empty(),
    )
    .is_err();
    let document = Document::for_file(&drafts, &gio::File::for_path(&held));
    let page = pages::added(&window, &document);
    let reading = document.clone();
    completed("the read", async move {
        reading.load(super::pages::consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        unwritable,
        "a file of mode 0444 is writable for this process (root's): the test \
         cannot hold its claim here"
    );
    assert!(document.read_only());
    let saves = begun(&document);
    document.set_text("changed");
    let edited = Instant::now();
    ran_for((pause() + pause()).saturating_sub(edited.elapsed()));
    assert_eq!(
        saves.get(),
        0,
        "a file the person may not write saved by itself"
    );
    assert!(document.is_modified());
    assert_eq!(bytes(&held), b"held\n");
    assert!(
        revealed_banners(&page)
            .iter()
            .all(|banner| banner == "You can read this file but not change it"),
        "a failure said"
    );
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// Requirement: M12.22 and M22.706, and the ruling on U+0000 of
/// 2026-12-29: a text showing the codes of bytes no encoding read is never
/// saved over its file, by itself or by hand. Technique:
/// equivalence partitioning, a file its byte order mark names UTF-8 whose
/// 0xE9 and 0x81 UTF-8 does not read, edited with autosave on. Oracle: the
/// file's bytes as written, and no save begun a pause after the edit.
fn autosave_not_over_codes() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let window = window();
    autosave(true);
    let shown = scratch.path().join("shown.txt");
    std::fs::write(&shown, b"\xef\xbb\xbfcaf\xe9 \x81\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&drafts, &gio::File::for_path(&shown));
    pages::added(&window, &document);
    let reading = document.clone();
    completed("the read", async move {
        reading.load(super::pages::consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(document.shows_codes());
    let saves = begun(&document);
    document.insert_at_cursor("typed ");
    let edited = Instant::now();
    ran_for((pause() + pause()).saturating_sub(edited.elapsed()));
    assert_eq!(saves.get(), 0, "bytes shown as codes saved by itself");
    assert!(document.is_modified());
    assert_eq!(bytes(&shown), b"\xef\xbb\xbfcaf\xe9 \x81\n");
    // Nor by hand: the file is never saved over (the ruling on U+0000 of
    // 2026-12-29), and its codes stay codes.
    let saving = document.clone();
    let refused = completed("the save by hand", async move { saving.save(None).await });
    assert!(refused.is_err_and(|error| error.matches(gio::IOErrorEnum::ReadOnly)));
    assert_eq!(bytes(&shown), b"\xef\xbb\xbfcaf\xe9 \x81\n");
    assert!(document.shows_codes());
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// The question shown over `window`, once it is.
fn question(window: &atomos_text_editor::window::Window) -> adw::AlertDialog {
    until("the question shown", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.is::<adw::AlertDialog>())
    });
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no question shown"))
}

/// How a question about a page's changes is asked in its window.
type Asking = fn(&atomos_text_editor::window::Window, &Page);

/// Requirement: M12.22, review decision 3: while a question about the
/// changes is open -- the tab's or the window's "Save changes?", Discard
/// Changes's -- the save due is not made, so that Discard leaves the file
/// as it was; Cancel keeps the changes, saved a pause later. Technique:
/// state-based testing over the three questions and the answers Discard and
/// Cancel, each asked within the pause after an edit and left open past
/// it. Oracle: the bytes of the file and the count of saves begun while the
/// question is open and after the answer.
fn autosave_held_by_question() {
    let scratch = scratch();
    // Each question, asked of a page with an edit due to be saved; a window
    // of its own for each, as the window's Discard closes it.
    let questions: [(&str, Asking); 3] = [
        ("tab", |window, _| {
            activate(window, "win.close-current-page");
        }),
        ("window", |window, _| window.close()),
        ("discard", |_, page| activate(page, "page.discard-changes")),
    ];
    for (name, ask) in questions {
        for answer in ["_Cancel", "_Discard"] {
            let window = window();
            autosave(true);
            let file = format!("{name}{answer}.txt");
            let (page, _) = opened(&window, scratch.path(), &file, b"one\n");
            let path = scratch.path().join(&file);
            let document = page.document();
            let saves = begun(&document);
            document.place_cursor(&document.end_iter());
            document.insert_at_cursor("\ntwo");
            let edited = Instant::now();
            ask(&window, &page);
            let dialog = question(&window);
            ran_for((pause() + pause()).saturating_sub(edited.elapsed()));
            assert_eq!(saves.get(), 0, "{name}: saved while asked");
            assert_eq!(bytes(&path), b"one\n", "{name}: saved while asked");
            respond(&dialog, answer);
            if answer == "_Cancel" {
                until("the changes saved after the answer", || {
                    bytes(&path) == b"one\ntwo\n" && !document.busy()
                });
                continue;
            }
            let answered = Instant::now();
            ran_for((pause() + pause()).saturating_sub(answered.elapsed()));
            assert_eq!(
                bytes(&path),
                b"one\n",
                "{name}: the discarded changes saved"
            );
            if name == "discard" {
                assert_eq!(text_of(&document), "one", "the file read again");
            }
        }
    }
    for other in super::windows().list() {
        other.destroy();
    }
    fresh_settings();
}
