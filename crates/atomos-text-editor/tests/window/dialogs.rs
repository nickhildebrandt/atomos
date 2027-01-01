// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialogs, answered as a person answers them: the question before
//! documents with unsaved changes close; the encoding and the language
//! dialog searched, chosen from and left; every row of the preferences
//! writing its setting, the font chosen in GTK's font dialog, and the
//! sample drawn in the pages' scheme.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_text_editor::document::Document;
use atomos_text_editor::encoding_dialog::EncodingDialog;
use atomos_text_editor::encoding_dialog::row::Row as EncodingRow;
use atomos_text_editor::language_dialog::LanguageDialog;
use atomos_text_editor::language_dialog::row::Row as LanguageRow;
use atomos_text_editor::preferences::{self, Preferences};
use atomos_text_editor::save_changes::{self, Answer};
use atomos_text_editor::settings::{self, keys};
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::Language;
use glib::translate::IntoGlib as _;
use gtk::pango;
use sourceview5::prelude::*;

use super::{
    activate, drained, fresh_settings, of_type, opened, page, respond, said, scratch, session,
    text_of, until, window,
};

/// The tests of this part.
pub(super) fn dialog_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_alert_saves_only_the_documents_left_checked",
            saves_checked,
        ),
        Test::new(
            "one_document_is_discarded_or_kept_as_answered",
            one_answered,
        ),
        Test::new(
            "the_question_holds_its_checks_weakly_and_a_check_gone_saves",
            checks_held_weakly,
        ),
        Test::new("the_alert_names_a_folder_however_it_is_reached", folders),
        Test::new(
            "the_encoding_dialog_finds_marks_and_chooses",
            encoding_found,
        ),
        Test::new(
            "an_encoding_chosen_reads_the_file_again_until_the_dialog_closes",
            encoding_reread,
        ),
        Test::new(
            "no_character_set_chooses_nothing_and_a_dialog_closed_twice_lets_go_once",
            encoding_unasked,
        ),
        Test::new(
            "reopening_a_changed_document_asks_and_cancel_keeps_its_text",
            reopen_asks,
        ),
        Test::new(
            "a_language_chosen_is_the_document_s_and_offered_first_again",
            language_chosen_is_offered,
        ),
        Test::new(
            "a_hidden_language_is_marked_nowhere_and_recent_ones_are_listed_once",
            language_hidden,
        ),
        Test::new("every_preferences_row_writes_its_setting", every_row),
        Test::new(
            "the_custom_font_is_chosen_in_gtk_s_font_dialog",
            custom_font,
        ),
        Test::new(
            "a_setting_that_cannot_be_written_keeps_its_value",
            locked_settings,
        ),
        Test::new(
            "a_preferences_dialog_without_settings_writes_nothing",
            without_settings,
        ),
        Test::new(
            "save_automatically_says_the_delay_the_settings_begin_with",
            autosave_delay_said,
        ),
        Test::new(
            "the_sample_is_drawn_in_the_scheme_of_the_desktop_s_style",
            sample_scheme,
        ),
        Test::new("the_sample_is_of_the_document_s_language", sample),
    ]
}

/// The row under `root` titled `title`, its mnemonic written.
fn titled<T: IsA<adw::PreferencesRow> + IsA<gtk::Widget>>(
    root: &impl IsA<gtk::Widget>,
    title: &str,
) -> T {
    of_type::<T>(root)
        .into_iter()
        .find(|row| row.title() == title)
        .unwrap_or_else(|| panic!("no row {title}"))
}

/// The dialog shown over `window`, of the type `T`.
fn presented_dialog<T: IsA<adw::Dialog>>(window: &Window) -> T {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
        .visible_dialog()
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no {} shown", T::static_type().name()))
}

/// Closes `dialog`, which `window` then no longer shows.
fn closed(window: &Window, dialog: &impl IsA<adw::Dialog>) {
    dialog.close();
    drained();
    assert!(window.visible_dialog().is_none());
}

/// Whether a row of the encoding or the language dialog carries the mark
/// of the document's choice.
fn marked(row: &impl IsA<gtk::Widget>) -> bool {
    of_type::<gtk::Image>(row).iter().any(|image| {
        image.icon_name().as_deref() == Some("object-select-symbolic") && image.is_visible()
    })
}

/// The search of a dialog.
fn search_of(dialog: &impl IsA<gtk::Widget>) -> gtk::SearchEntry {
    of_type::<gtk::SearchEntry>(dialog)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the dialog has no search"))
}

/// The page a dialog's stack shows, the stack being the one with a page
/// named `one`.
fn page_shown(dialog: &impl IsA<gtk::Widget>, one: &str) -> Option<String> {
    of_type::<adw::ViewStack>(dialog)
        .into_iter()
        .find(|stack| stack.child_by_name(one).is_some())
        .and_then(|stack| stack.visible_child_name())
        .map(|name| name.to_string())
}

/// Enter in a search.
fn entered(search: &gtk::SearchEntry) {
    search.emit_by_name::<()>("activate", &[]);
    drained();
}

/// Escape in a search.
fn escaped(search: &gtk::SearchEntry) {
    search.emit_by_name::<()>("stop-search", &[]);
    drained();
}

// The question before closing.

/// The answer the alert gives, once the person gave it.
type Asked = Rc<RefCell<Option<Answer>>>;

/// Asks over `window` whether `documents` are saved.
fn asked(window: &Window, documents: &[Document]) -> Asked {
    let answer: Asked = Rc::default();
    let given = answer.clone();
    let parent = window.clone();
    let documents = documents.to_vec();
    glib::spawn_future_local(async move {
        let reply = save_changes::ask(&parent, &documents).await;
        given.replace(Some(reply));
    });
    drained();
    answer
}

/// The answer, once given.
fn answered(answer: &Asked) -> Answer {
    until("the answer", || answer.borrow().is_some());
    answer.take().unwrap_or_else(|| panic!("no answer"))
}

/// The documents an alert lists: each one's title, folder, and whether it
/// is checked to be saved.
fn alert_rows(dialog: &adw::AlertDialog) -> Vec<(String, String, bool)> {
    of_type::<adw::ActionRow>(dialog)
        .iter()
        .map(|row| {
            let check = of_type::<gtk::CheckButton>(row)
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("a row has no check"));
            (
                row.title().to_string(),
                row.subtitle().map_or_default(|text| text.to_string()),
                check.is_active(),
            )
        })
        .collect()
}

/// Two documents, one with a file and one a draft: both listed checked,
/// with the folder each is saved in; the one unchecked is not saved.
fn saves_checked() {
    let window = window();
    let home =
        tempfile::tempdir_in(glib::home_dir()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drafts = scratch();
    let kept = Document::for_file(
        drafts.path(),
        &gio::File::for_path(home.path().join("notes.txt")),
    );
    kept.set_text("kept");
    let draft = Document::new(drafts.path());
    draft.set_text("Shopping list");
    let answer = asked(&window, &[kept.clone(), draft.clone()]);
    let dialog = presented_dialog::<adw::AlertDialog>(&window);
    assert_eq!(dialog.heading().as_deref(), Some("Save Changes?"));
    assert_eq!(dialog.response_label("discard"), "_Discard All");
    assert_eq!(
        dialog.response_appearance("discard"),
        adw::ResponseAppearance::Destructive
    );
    assert_eq!(dialog.default_response().as_deref(), Some("save"));
    assert_eq!(dialog.close_response(), "cancel");
    let folder = format!(
        "~/{}",
        home.path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    );
    // No Documents folder is configured: a draft goes to the home folder.
    assert_eq!(
        alert_rows(&dialog),
        vec![
            ("notes.txt".to_owned(), folder, true),
            ("Shopping list (new)".to_owned(), "~/".to_owned(), true),
        ]
    );
    let checks = of_type::<gtk::CheckButton>(&dialog);
    assert_eq!(checks.len(), 2);
    checks[1].set_active(false);
    respond(&dialog, "_Save");
    assert_eq!(answered(&answer), Answer::Save(vec![kept.clone()]));
    assert!(window.visible_dialog().is_none());
    kept.set_modified(false);
    draft.set_modified(false);
    window.destroy();
}

/// The question holds its checks only weakly while it waits for the
/// answer (R12.3): a check that went meanwhile is freed, and its document
/// is saved as the check showed it, checked; an unchecked one is not.
fn checks_held_weakly() {
    let window = window();
    let drafts = scratch();
    let gone = Document::new(drafts.path());
    gone.set_text("Gone row");
    let unchecked = Document::new(drafts.path());
    unchecked.set_text("Unchecked row");
    let answer = asked(&window, &[gone.clone(), unchecked.clone()]);
    let dialog = presented_dialog::<adw::AlertDialog>(&window);
    let rows = of_type::<adw::ActionRow>(&dialog);
    let [first, second] = rows.as_slice() else {
        panic!("{} rows are listed", rows.len());
    };
    let check_of = |row: &adw::ActionRow| {
        of_type::<gtk::CheckButton>(row)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("a row has no check"))
    };
    check_of(second).set_active(false);
    let freed = check_of(first).downgrade();
    let group = first
        .ancestor(adw::PreferencesGroup::static_type())
        .and_downcast::<adw::PreferencesGroup>()
        .unwrap_or_else(|| panic!("the row is in no group"));
    group.remove(first);
    drop(rows);
    drained();
    assert!(
        freed.upgrade().is_none(),
        "the question holds a check while it waits"
    );
    respond(&dialog, "_Save");
    assert_eq!(answered(&answer), Answer::Save(vec![gone.clone()]));
    gone.set_modified(false);
    unchecked.set_modified(false);
    window.destroy();
}

/// No document is closed without a question; one document is discarded
/// with "Discard" alone, kept with Cancel, and kept when the alert is
/// closed.
fn one_answered() {
    let window = window();
    let document = page(&window).document();
    document.insert_at_cursor("one");
    let nothing = asked(&window, &[]);
    assert_eq!(answered(&nothing), Answer::Discard);
    assert!(window.visible_dialog().is_none(), "nothing was asked");
    for (label, expected) in [("_Discard", Answer::Discard), ("_Cancel", Answer::Cancel)] {
        let answer = asked(&window, std::slice::from_ref(&document));
        let dialog = presented_dialog::<adw::AlertDialog>(&window);
        assert_eq!(dialog.response_label("discard"), "_Discard");
        respond(&dialog, label);
        assert_eq!(answered(&answer), expected, "{label}");
    }
    let answer = asked(&window, std::slice::from_ref(&document));
    let dialog = presented_dialog::<adw::AlertDialog>(&window);
    closed(&window, &dialog);
    assert_eq!(answered(&answer), Answer::Cancel);
    document.set_modified(false);
    window.destroy();
}

/// The folder of the file system's root is the root, and a folder no
/// local path names is written as its address.
fn folders() {
    let window = window();
    let drafts = scratch();
    let root = Document::for_file(drafts.path(), &gio::File::for_path("/"));
    let resource = Document::for_file(
        drafts.path(),
        &gio::File::for_uri("resource:///de/ts13/atomos/notes.txt"),
    );
    let answer = asked(&window, &[root, resource]);
    let dialog = presented_dialog::<adw::AlertDialog>(&window);
    assert_eq!(
        alert_rows(&dialog),
        vec![
            ("/".to_owned(), "/".to_owned(), true),
            (
                "notes.txt".to_owned(),
                "resource:///de/ts13/atomos".to_owned(),
                true
            ),
        ]
    );
    respond(&dialog, "_Cancel");
    assert_eq!(answered(&answer), Answer::Cancel);
    window.destroy();
}

// The encoding dialog.

/// The encoding dialog of the window's page, as Reopen With Encoding
/// opens it.
fn opened_encoding_dialog(window: &Window) -> EncodingDialog {
    activate(&page(window), "page.reopen-with-encoding");
    presented_dialog(window)
}

/// The character sets of the marked rows.
fn marked_charsets(rows: &[EncodingRow]) -> Vec<String> {
    rows.iter()
        .filter(|row| marked(*row))
        .map(|row| row.charset().to_owned())
        .collect()
}

/// The search keeps the encodings it names, by their registered names
/// too, says where it names none, and Enter chooses the first kept: the
/// file is read in it, which the mark follows; Escape leaves. The rows are
/// the model's offered encodings, each once, named by region and
/// registered name.
fn encoding_found() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "plain.txt", b"plain\n");
    let document = page.document();
    let dialog = opened_encoding_dialog(&window);
    assert_eq!(
        atomos_desktop_testkit::motion::violations(&dialog),
        Vec::<String>::new()
    );
    assert_eq!(dialog.document(), document);
    let rows = of_type::<EncodingRow>(&dialog);
    assert_eq!(
        rows.len(),
        atomos_text_editor_model::encoding::OFFERED.len()
    );
    assert_eq!(
        encoding_row(&rows, "WINDOWS-1252").title(),
        "Western European (Windows-1252)"
    );
    assert_eq!(marked_charsets(&rows), vec![document.charset()]);
    let search = search_of(&dialog);
    search.set_text("8859-15");
    let kept: Vec<&EncodingRow> = rows.iter().filter(|row| row.is_visible()).collect();
    assert_ne!(kept.len(), 0);
    assert!(kept.iter().all(|row| {
        row.charset().to_lowercase().contains("8859-15")
            || row.title().to_lowercase().contains("8859-15")
    }));
    assert_eq!(page_shown(&dialog, "empty").as_deref(), Some("encodings"));
    search.set_text("no such encoding");
    assert!(rows.iter().all(|row| !row.is_visible()));
    assert_eq!(page_shown(&dialog, "empty").as_deref(), Some("empty"));
    let before = document.charset();
    entered(&search);
    assert_eq!(document.charset(), before, "Enter chose what is not shown");
    search.set_text("Windows-1252");
    let first = rows.iter().find(|row| row.is_visible()).map_or_else(
        || panic!("Windows-1252 is not found"),
        |row| row.charset().to_owned(),
    );
    assert_eq!(first, "WINDOWS-1252");
    entered(&search);
    until("the file read in Windows-1252", || {
        document.charset() == first && !document.busy()
    });
    assert_eq!(marked_charsets(&rows), vec![first]);
    escaped(&search);
    assert!(window.visible_dialog().is_none(), "Escape left the dialog");
    document.set_modified(false);
    window.destroy();
}

/// The row of `charset` among `rows`.
fn encoding_row(rows: &[EncodingRow], charset: &str) -> EncodingRow {
    rows.iter()
        .find(|row| row.charset() == charset)
        .cloned()
        .unwrap_or_else(|| panic!("no row of {charset}"))
}

/// A file read again in the encoding chosen, once the save that runs as
/// it is chosen has ended; one gone says so; and a closed dialog no
/// longer follows the document.
fn encoding_reread() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "accent.txt", b"caf\xc3\xa9\n");
    let document = page.document();
    assert_eq!(document.charset(), "UTF-8");
    let dialog = opened_encoding_dialog(&window);
    let rows = of_type::<EncodingRow>(&dialog);
    // A save, begun by its key say, runs as the encoding is chosen.
    let saving = document.clone();
    glib::spawn_future_local(async move {
        saving
            .save(None)
            .await
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
    WidgetExt::activate(&encoding_row(&rows, "ISO-8859-15"));
    until("the file read in Latin-9", || {
        text_of(&document) == "caf\u{c3}\u{a9}" && !document.busy()
    });
    assert_eq!(document.charset(), "ISO-8859-15");
    assert_eq!(marked_charsets(&rows), vec!["ISO-8859-15".to_owned()]);
    std::fs::remove_file(scratch.path().join("accent.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    WidgetExt::activate(&encoding_row(&rows, "UTF-8"));
    until("the failure", || {
        document.failure().is_some() && !document.busy()
    });
    let shown = marked_charsets(&rows);
    closed(&window, &dialog);
    document.set_charset("UTF-16".to_owned());
    drained();
    assert_eq!(marked_charsets(&rows), shown, "a closed dialog followed");
    document.set_modified(false);
    window.destroy();
}

/// The dialog's action without a character set chooses nothing; a dialog
/// presented again after it closed, and closed again, follows the document
/// no more, letting go of it once.
fn encoding_unasked() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    atomos_text_editor::encoding_dialog::choose(&page, &document);
    let dialog: EncodingDialog = presented_dialog(&window);
    let rows = of_type::<EncodingRow>(&dialog);
    let before = document.charset();
    WidgetExt::activate_action(&dialog, "document.encoding", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(
        document.charset(),
        before,
        "an encoding was chosen without a character set"
    );
    assert_eq!(marked_charsets(&rows), vec![before.clone()]);
    closed(&window, &dialog);
    dialog.present(Some(&window));
    drained();
    closed(&window, &dialog);
    document.set_charset("UTF-16".to_owned());
    drained();
    assert_eq!(
        marked_charsets(&rows),
        vec![before],
        "a dialog closed twice followed the document"
    );
    document.set_modified(false);
    window.destroy();
}

/// A document with changes is read again in an encoding chosen only once
/// the person agrees to lose them (GNOME Text Editor's own question,
/// 9383f5c): Cancel keeps the text, still modified, and its file is not
/// read; "Discard Changes and Reopen" reads it in the encoding chosen.
/// Oracle: the text typed before and after each answer; the Windows-1252
/// bytes 0x80 and 0x93 read as U+20AC and U+201C (the WHATWG encoding
/// standard's index-windows-1252).
fn reopen_asks() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "letter.txt", b"5 \x80 \x93ok\n");
    let document = page.document();
    assert_eq!(text_of(&document), "5 \u{20ac} \u{201c}ok");
    document.insert_at_cursor("typed ");
    assert!(document.is_modified());
    let dialog = opened_encoding_dialog(&window);
    let rows = of_type::<EncodingRow>(&dialog);
    WidgetExt::activate(&encoding_row(&rows, "ISO-8859-1"));
    let question = presented_dialog::<adw::AlertDialog>(&window);
    assert_eq!(
        question.heading().as_deref(),
        Some("Reopen With a Different Encoding?")
    );
    assert_eq!(
        question.body().as_str(),
        "Unsaved changes will be permanently lost."
    );
    assert_eq!(question.default_response().as_deref(), Some("cancel"));
    respond(&question, "_Cancel");
    drained();
    assert_eq!(text_of(&document), "typed 5 \u{20ac} \u{201c}ok");
    assert!(document.is_modified(), "the changes were set aside");
    assert_eq!(document.charset(), "WINDOWS-1252");
    WidgetExt::activate(&encoding_row(&rows, "ISO-8859-1"));
    let question = presented_dialog::<adw::AlertDialog>(&window);
    respond(&question, "_Discard Changes and Reopen");
    until("the file read in Latin-1", || {
        document.charset() == "ISO-8859-1" && !document.busy()
    });
    assert_eq!(text_of(&document), "5 \u{80} \u{93}ok");
    assert!(!document.is_modified());
    closed(&window, &dialog);
    window.destroy();
}

// The language dialog.

/// The language dialog of the window's page.
fn opened_language_dialog(window: &Window) -> LanguageDialog {
    activate(&page(window), "page.change-language");
    presented_dialog(window)
}

/// A row's language's identifier, `None` for plain text.
fn row_language(row: &LanguageRow) -> Option<String> {
    row.language().map(|language| language.id().to_string())
}

/// The identifiers of the marked rows.
fn marked_languages(rows: &[LanguageRow]) -> Vec<Option<String>> {
    rows.iter()
        .filter(|row| marked(*row))
        .map(row_language)
        .collect()
}

/// The row of the language `id` among `rows`, `None` for plain text.
fn language_row(rows: &[LanguageRow], id: Option<&str>) -> LanguageRow {
    rows.iter()
        .find(|row| row_language(row).as_deref() == id)
        .cloned()
        .unwrap_or_else(|| panic!("no row of {id:?}"))
}

/// The dialog's two lists: the rows of the languages last chosen, and the
/// list of every other, plain text's, with its rows.
fn lists(dialog: &LanguageDialog) -> (Vec<LanguageRow>, gtk::ListBox, Vec<LanguageRow>) {
    let rows = of_type::<LanguageRow>(dialog);
    let other = language_row(&rows, None)
        .parent()
        .and_downcast::<gtk::ListBox>()
        .unwrap_or_else(|| panic!("plain text is listed nowhere"));
    let (others, recent): (Vec<LanguageRow>, Vec<LanguageRow>) = rows
        .into_iter()
        .partition(|row| row.parent().as_ref() == Some(other.upcast_ref()));
    (recent, other, others)
}

/// The language GtkSourceView names `id`.
fn known_language(id: &str) -> sourceview5::Language {
    sourceview5::LanguageManager::default()
        .language(id)
        .unwrap_or_else(|| panic!("GtkSourceView knows no {id}"))
}

/// Whether the document's language is a person's choice of `id`.
fn chosen_as(document: &Document, id: &str) -> bool {
    matches!(document.language_choice(), Some(Language::Id(chosen)) if chosen.as_str() == id)
}

/// The search finds a language and Enter chooses it; a row activated
/// chooses its language, the same one again nothing; the dialog follows
/// the document; Escape leaves; and the language chosen comes first when
/// the dialog opens again.
fn language_chosen_is_offered() {
    let window = window();
    let document = page(&window).document();
    assert!(document.language().is_none());
    let dialog = opened_language_dialog(&window);
    assert_eq!(
        atomos_desktop_testkit::motion::violations(&dialog),
        Vec::<String>::new()
    );
    let rows = of_type::<LanguageRow>(&dialog);
    let (recent, other, others) = lists(&dialog);
    assert_eq!(recent, Vec::<LanguageRow>::new());
    // R23.4: the other languages after plain text, in the desktop's one
    // order of names (decision 0205).
    let names: Vec<String> = others
        .iter()
        .filter_map(|row| row.language().map(|language| language.name().to_string()))
        .collect();
    assert!(names.len() > 100, "{}", names.len());
    assert!(
        names
            .windows(2)
            .all(|pair| atomos_matching::compare_names(&pair[0], &pair[1])
                != std::cmp::Ordering::Greater),
        "{names:?}"
    );
    assert_eq!(marked_languages(&rows), vec![None]);
    let search = search_of(&dialog);
    search.set_text("rust");
    let kept: Vec<&LanguageRow> = rows.iter().filter(|row| row.is_visible()).collect();
    assert!(
        kept.iter()
            .any(|row| row_language(row).as_deref() == Some("rust"))
    );
    assert!(kept.iter().all(|row| {
        row_language(row).unwrap_or_default().contains("rust")
            || row.title().to_lowercase().contains("rust")
    }));
    assert_eq!(
        page_shown(&dialog, "no-search-results-page").as_deref(),
        Some("document-languages-page")
    );
    search.set_text("no such language");
    assert!(rows.iter().all(|row| !row.is_visible()));
    assert_eq!(
        page_shown(&dialog, "no-search-results-page").as_deref(),
        Some("no-search-results-page")
    );
    entered(&search);
    assert!(
        document.language().is_none(),
        "Enter chose what is not shown"
    );
    search.set_text("rust");
    entered(&search);
    assert!(chosen_as(&document, "rust"));
    assert_eq!(
        dialog.language().map(|language| language.id().to_string()),
        Some("rust".to_owned())
    );
    assert_eq!(marked_languages(&rows), vec![Some("rust".to_owned())]);
    search.set_text("");
    assert!(rows.iter().all(WidgetExt::is_visible));
    let rust = language_row(&rows, Some("rust"));
    other.emit_by_name::<()>("row-activated", &[&rust]);
    other.emit_by_name::<()>("row-activated", &[&gtk::ListBoxRow::new()]);
    drained();
    assert!(chosen_as(&document, "rust"), "a row of no language chose");
    other.emit_by_name::<()>("row-activated", &[&language_row(&rows, None)]);
    drained();
    assert!(document.language().is_none());
    assert_eq!(document.language_choice(), Some(Language::Plain));
    document.choose_language(Some(&known_language("c")));
    drained();
    assert_eq!(marked_languages(&rows), vec![Some("c".to_owned())]);
    other.emit_by_name::<()>("row-activated", &[&rust]);
    drained();
    assert!(chosen_as(&document, "rust"));
    escaped(&search);
    assert!(window.visible_dialog().is_none(), "Escape left the dialog");
    assert!(session().frequent_languages().iter().any(|id| id == "rust"));
    let again = opened_language_dialog(&window);
    let (first, _, others) = lists(&again);
    assert!(
        first
            .iter()
            .any(|row| row_language(row).as_deref() == Some("rust"))
    );
    assert_eq!(marked_languages(&first), vec![Some("rust".to_owned())]);
    assert!(
        others
            .iter()
            .all(|row| row_language(row).as_deref() != Some("rust")),
        "a recent language listed twice"
    );
    assert!(
        of_type::<adw::PreferencesGroup>(&again)
            .iter()
            .any(|group| group.title() == "Other Document Types")
    );
    closed(&window, &again);
    document.set_modified(false);
    window.destroy();
}

/// A document of a language the dialog does not show has no row marked;
/// the languages last chosen are listed once each, and only those shown.
fn language_hidden() {
    let manager = sourceview5::LanguageManager::default();
    let hidden = manager
        .language_ids()
        .iter()
        .filter_map(|id| manager.language(id))
        .find(sourceview5::Language::is_hidden)
        .unwrap_or_else(|| panic!("GtkSourceView hides no language"));
    let window = window();
    let document = page(&window).document();
    document.choose_language(Some(&hidden));
    let dialog = opened_language_dialog(&window);
    assert_eq!(
        marked_languages(&of_type::<LanguageRow>(&dialog)),
        Vec::<Option<String>>::new()
    );
    assert!(dialog.language().is_none());
    closed(&window, &dialog);
    let recent = [
        "rust".to_owned(),
        "rust".to_owned(),
        "no-such-language".to_owned(),
        hidden.id().to_string(),
    ];
    let listed = LanguageDialog::new(&recent);
    listed.present(Some(&window));
    drained();
    let (recent, _, others) = lists(&listed);
    assert_eq!(
        recent.iter().map(row_language).collect::<Vec<_>>(),
        vec![Some("rust".to_owned())]
    );
    assert!(others.iter().all(|row| {
        let id = row_language(row);
        id.as_deref() != Some("rust") && id.as_deref() != Some(hidden.id().as_str())
    }));
    closed(&window, &listed);
    document.set_modified(false);
    window.destroy();
}

// The preferences.

/// The preferences over the window.
fn preferences_of(window: &Window) -> Preferences {
    activate(window, "app.preferences");
    presented_dialog(window)
}

/// The sample of the preferences.
fn sample_view(dialog: &Preferences) -> sourceview5::View {
    of_type::<sourceview5::View>(dialog)
        .into_iter()
        .find(|view| view.has_css_class("font-preview"))
        .unwrap_or_else(|| panic!("the preferences have no sample"))
}

/// The switches of the preferences and the settings they write.
const SWITCHES: [(&str, &str); 8] = [
    ("Display _Line Numbers", keys::SHOW_LINE_NUMBERS),
    ("_Highlight Current Line", keys::HIGHLIGHT_CURRENT_LINE),
    ("Display _Overview Map", keys::SHOW_MAP),
    ("Show _Right Margin", keys::SHOW_RIGHT_MARGIN),
    ("_Wrap Lines Automatically (Alt+W)", keys::WRAP_TEXT),
    ("A_uto Indentation", keys::AUTO_INDENT),
    ("_Discover Document Settings", keys::DISCOVER_SETTINGS),
    ("_Restore Session", keys::RESTORE_SESSION),
];

/// Every switch, spin and the character row write their settings; the
/// indent width follows the tab width where it is the tab width.
fn every_row() {
    let window = window();
    let settings = fresh_settings();
    let dialog = preferences_of(&window);
    let sample = sample_view(&dialog);
    for (title, key) in SWITCHES {
        let row: adw::SwitchRow = titled(&dialog, title);
        let before = settings.boolean(key);
        assert_eq!(row.is_active(), before, "{title}");
        row.set_active(!before);
        assert_eq!(settings.boolean(key), !before, "{title}");
        row.set_active(before);
        assert_eq!(settings.boolean(key), before, "{title}");
    }
    assert_eq!(
        sample.shows_line_numbers(),
        settings.boolean(keys::SHOW_LINE_NUMBERS)
    );
    let margin: adw::SpinRow = titled(&dialog, "_Margin Position");
    margin.set_value(100.0);
    assert_eq!(settings.uint(keys::RIGHT_MARGIN_POSITION), 100);
    let tab: adw::SpinRow = titled(&dialog, "Spaces Per _Tab");
    let indent: adw::SpinRow = titled(&dialog, "Spaces Per _Indent");
    assert_eq!(settings.int(keys::INDENT_WIDTH), -1);
    tab.set_value(4.0);
    assert_eq!(settings.uint(keys::TAB_WIDTH), 4);
    until("the indent width following", || {
        (indent.value() - 4.0).abs() < 0.5
    });
    assert_eq!(settings.int(keys::INDENT_WIDTH), -1, "showing it wrote it");
    indent.set_value(2.0);
    drained();
    assert_eq!(settings.int(keys::INDENT_WIDTH), 2);
    indent.set_value(4.0);
    drained();
    assert_eq!(settings.int(keys::INDENT_WIDTH), -1, "the tab width again");
    let character: adw::ComboRow = titled(&dialog, "_Character");
    settings
        .set_string(keys::INDENT_STYLE, "tab")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the character row showing tabs", || {
        character.selected() == 1
    });
    character.set_selected(0);
    assert_eq!(settings.string(keys::INDENT_STYLE), "space");
    closed(&window, &dialog);
    fresh_settings();
    drained();
    window.destroy();
}

/// The font dialogs GTK shows.
fn font_dialogs() -> Vec<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .filter(|window| window.type_().name() == "GtkFontChooserDialog" && window.is_visible())
        .collect()
}

/// The custom font's row activated: GTK's font dialog, given `font` and
/// answered with `response`; returns once the dialog has closed.
fn font_chosen(row: &adw::ActionRow, font: &str, response: gtk::ResponseType) {
    row.emit_by_name::<()>("activated", &[]);
    until("the font dialog", || !font_dialogs().is_empty());
    let dialog = font_dialogs().remove(0);
    dialog.set_property("font", font);
    dialog.emit_by_name::<()>("response", &[&response.into_glib()]);
    until("the font dialog closing", || font_dialogs().is_empty());
}

/// The size of the font a setting names, in points.
fn points(font: &str) -> i32 {
    pango::FontDescription::from_string(font).size() / pango::SCALE
}

/// The custom font's switch turns the font on, its row opens GTK's font
/// dialog, and the font chosen there is written; a dialog dismissed or
/// failing writes nothing.
fn custom_font() {
    let settings = fresh_settings();
    let window = window();
    let dialog = preferences_of(&window);
    let expander: adw::ExpanderRow = titled(&dialog, "Custom _Font");
    let switch = of_type::<gtk::Switch>(&expander)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the custom font has no switch"));
    assert!(!switch.is_active());
    switch.set_active(true);
    assert!(!settings.boolean(keys::USE_SYSTEM_FONT));
    assert!(expander.is_expanded());
    let row: adw::ActionRow = titled(&expander, &settings.string(keys::CUSTOM_FONT));
    assert!(row.is_sensitive());
    font_chosen(&row, "Monospace 15", gtk::ResponseType::Ok);
    until("the font written", || {
        points(&settings.string(keys::CUSTOM_FONT)) == 15
    });
    until("the row naming the font", || {
        row.title() == settings.string(keys::CUSTOM_FONT)
    });
    for response in [gtk::ResponseType::Cancel, gtk::ResponseType::Other(42)] {
        font_chosen(&row, "Monospace 9", response);
        drained();
        assert_eq!(
            points(&settings.string(keys::CUSTOM_FONT)),
            15,
            "{response:?}"
        );
    }
    switch.set_active(false);
    assert!(settings.boolean(keys::USE_SYSTEM_FONT));
    closed(&window, &dialog);
    fresh_settings();
    drained();
    window.destroy();
}

/// Settings whose `locked` keys an administrator locked: GLib's keyfile
/// backend over `directory`, which reads its locks from there.
fn locked(directory: &Path, locked: &[&str]) -> gio::Settings {
    let mut lines = String::new();
    for key in locked {
        lines.push_str("/de/ts13/atomos/TextEditor/");
        lines.push_str(key);
        lines.push('\n');
    }
    std::fs::write(directory.join("locks"), lines)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // The backend's type is known once one is made; one with the
    // directory of its locks is made by its properties.
    let _ =
        gio::keyfile_settings_backend_new(&directory.join("unused").to_string_lossy(), "/", None);
    let kind = glib::Type::from_name("GKeyfileSettingsBackend")
        .unwrap_or_else(|| panic!("GLib has no keyfile backend"));
    let backend = glib::Object::builder_with_type(kind)
        .property(
            "filename",
            directory.join("settings").to_string_lossy().as_ref(),
        )
        .property("root-path", "/")
        .property("defaults-dir", directory.to_string_lossy().as_ref())
        .build()
        .downcast::<gio::SettingsBackend>()
        .unwrap_or_else(|_| panic!("the keyfile backend is no settings backend"));
    gio::Settings::with_backend(settings::SCHEMA.word(), &backend)
}

/// A setting an administrator locked is not written: the indent width
/// shown and the font chosen are kept from it.
fn locked_settings() {
    let scratch = scratch();
    let settings = locked(scratch.path(), &[keys::INDENT_WIDTH, keys::CUSTOM_FONT]);
    assert!(!settings.is_writable(keys::INDENT_WIDTH));
    assert!(settings.is_writable(keys::USE_SYSTEM_FONT));
    let window = window();
    preferences::show(&window, &settings, None);
    let dialog = presented_dialog::<Preferences>(&window);
    let indent: adw::SpinRow = titled(&dialog, "Spaces Per _Indent");
    indent.set_value(3.0);
    drained();
    assert_eq!(settings.int(keys::INDENT_WIDTH), -1);
    let expander: adw::ExpanderRow = titled(&dialog, "Custom _Font");
    let switch = of_type::<gtk::Switch>(&expander)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the custom font has no switch"));
    switch.set_active(true);
    assert!(!settings.boolean(keys::USE_SYSTEM_FONT));
    let font = settings.string(keys::CUSTOM_FONT);
    let row: adw::ActionRow = titled(&expander, &font);
    font_chosen(&row, "Monospace 15", gtk::ResponseType::Ok);
    drained();
    assert_eq!(settings.string(keys::CUSTOM_FONT), font);
    closed(&window, &dialog);
    window.destroy();
}

/// The English numerals for one to ten, written independently of the
/// program, which says its delay in words.
const NUMERALS: [&str; 10] = [
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
];

/// Verifies: R22.13, M12.22. Technique: partition (the default, the one
/// figure two sources say). Oracle: the schema's default, read from the
/// compiled schema, and English numerals; R22.13's figure.
///
/// "Save Automatically" says, in words, the delay the settings begin with
/// -- the file saved that long after typing stops, every change in a draft
/// within it -- and that delay is at most R22.13's two seconds.
fn autosave_delay_said() {
    let settings = fresh_settings();
    let delay = settings
        .default_value(keys::AUTO_SAVE_DELAY)
        .and_then(|value| value.get::<u32>())
        .unwrap_or_else(|| panic!("auto-save-delay has no default"));
    assert!(
        delay <= 2,
        "R22.13: a draft at most 2 s after an edit, not {delay} s"
    );
    let words = usize::try_from(delay)
        .ok()
        .and_then(|delay| NUMERALS.get(delay.checked_sub(1)?))
        .unwrap_or_else(|| panic!("no numeral for {delay}"));
    let window = window();
    preferences::show(&window, &settings, None);
    let dialog = presented_dialog::<Preferences>(&window);
    let row: adw::SwitchRow = titled(&dialog, "Save _Automatically");
    assert_eq!(
        row.subtitle().map_or_default(|text| text.to_string()),
        format!(
            "Save documents that have a file {words} seconds after typing stops and when \
             the window loses focus. Drafts keep every change within {words} seconds all \
             the same"
        )
    );
    closed(&window, &dialog);
    window.destroy();
}

/// A preferences dialog made without settings, as a builder makes one,
/// writes no indent width, asks for no font, and goes without undoing
/// what it never did.
fn without_settings() {
    let settings = fresh_settings();
    let window = window();
    let dialog = glib::Object::new::<Preferences>();
    dialog.present(Some(&window));
    drained();
    let indent: adw::SpinRow = titled(&dialog, "Spaces Per _Indent");
    indent.set_value(3.0);
    drained();
    assert_eq!(settings.int(keys::INDENT_WIDTH), -1);
    let expander: adw::ExpanderRow = titled(&dialog, "Custom _Font");
    let switch = of_type::<gtk::Switch>(&expander)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the custom font has no switch"));
    switch.set_active(true);
    let row: adw::ActionRow = titled(&expander, "");
    assert!(row.is_sensitive());
    row.emit_by_name::<()>("activated", &[]);
    drained();
    assert!(font_dialogs().is_empty(), "a font was asked for nothing");
    assert!(settings.boolean(keys::USE_SYSTEM_FONT));
    closed(&window, &dialog);
    drop(dialog);
    window.destroy();
}

/// The sample is drawn in the scheme the pages are, and follows the
/// desktop's style as they do; no scheme is offered to choose.
fn sample_scheme() {
    let window = window();
    let dialog = preferences_of(&window);
    assert!(
        of_type::<sourceview5::StyleSchemePreview>(&dialog).is_empty(),
        "a scheme is offered"
    );
    let buffer = sample_view(&dialog)
        .buffer()
        .downcast::<sourceview5::Buffer>()
        .unwrap_or_else(|_| panic!("the sample is no GtkSourceView buffer"));
    let drawn = || {
        drained();
        buffer
            .style_scheme()
            .map_or_default(|scheme| scheme.id().to_string())
    };
    assert_eq!(drawn(), atomos_text_editor::style::LIGHT_SCHEME);
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    assert_eq!(drawn(), atomos_text_editor::style::DARK_SCHEME);
    styles.set_color_scheme(adw::ColorScheme::Default);
    assert_eq!(drawn(), atomos_text_editor::style::LIGHT_SCHEME);
    closed(&window, &dialog);
    window.destroy();
}

/// The sample is of the document's language where the dialog has one of
/// it, the cursor on its fourth line.
fn sample() {
    let window = window();
    let document = page(&window).document();
    document.choose_language(Some(&known_language("c")));
    let dialog = preferences_of(&window);
    let buffer = sample_view(&dialog)
        .buffer()
        .downcast::<sourceview5::Buffer>()
        .unwrap_or_else(|_| panic!("the sample is no GtkSourceView buffer"));
    assert_eq!(
        buffer.language().map(|language| language.id().to_string()),
        Some("c".to_owned())
    );
    let (start, end) = buffer.bounds();
    assert!(
        buffer
            .text(&start, &end, false)
            .starts_with("#include <stdio.h>")
    );
    assert_eq!(buffer.iter_at_mark(&buffer.get_insert()).line(), 3);
    closed(&window, &dialog);
    document.set_modified(false);
    window.destroy();
}
