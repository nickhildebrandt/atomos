// SPDX-License-Identifier: GPL-3.0-or-later

//! A file another program changed since the page read or saved it, as a
//! person meets it (item 7 of the port record; clarity rounds 35, 37 and
//! 46): Save, and the Save of the question before closing, write nothing
//! over the other program's text, and the info bar says so with Save a
//! Copy beside Discard Changes and Reload; the person's word -- a file they
//! name, the file chooser asking before it replaces one -- writes their
//! text; a file gone since is written anew. A draft restored over its file
//! is compared with the file as the person last read or saved it, which
//! the session lists with the draft: one changed while the program was
//! closed is told as one changed while it is open. The bar is drawn and
//! named in English and German.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::translations;
use atomos_desktop_testkit::wait::{completed, drained, ran_for, until_undrained};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_SAVED;
use atomos_text_editor::application;
use atomos_text_editor::document::Document;
use atomos_text_editor::messages;
use atomos_text_editor::page::Page;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::Stamp;

use crate::editing::autosave;
use crate::encodings::alert;
use crate::pages::{
    added, draft_of, ended_slot, file_chooser, info_button, info_shown, info_stack, loaded,
    page_alert, press, press_button, saving_as, set_mode, started,
};
use crate::restoring::session_file::read_state;
use crate::restoring::shown::{newest, page_of_file, read_file};
use crate::restoring::{own, session_ended};
use crate::shell::{alert_headed, respond_with};
use crate::{
    bytes, drawn_and_named, file_stamp, fresh_settings, of_type, opened, page, respond, said,
    scratch, text_of, until, window, windows,
};

/// The tests of this part.
pub(super) fn overwrite_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_save_over_another_program_s_change_writes_nothing_and_says_so",
            saved_over_change_refused,
        ),
        Test::new(
            "save_a_copy_writes_the_person_s_text_beside_another_program_s_change",
            copied,
        ),
        Test::new(
            "save_as_to_the_file_s_own_name_writes_over_another_program_s_change",
            replaced_by_word,
        ),
        Test::new(
            "a_save_on_closing_over_another_program_s_change_keeps_the_window_on_its_page",
            refused_on_closing,
        ),
        Test::new("a_file_gone_since_its_read_is_saved_anew", gone),
        Test::new(
            "a_file_that_cannot_be_asked_is_not_saved_and_the_error_is_said",
            unaskable,
        ),
        Test::new(
            "a_change_the_watch_tells_offers_its_one_act_until_a_save_is_refused",
            watched,
        ),
        Test::new(
            "a_file_read_in_an_encoding_found_is_saved_and_refused_over_a_change",
            found_saved_then_refused,
        ),
        Test::new(
            "a_file_named_that_is_not_there_yet_saves_itself",
            missing_autosaved,
        ),
        Test::new(
            "the_refused_save_is_drawn_and_named_in_english_and_german",
            refused_bar_drawn,
        ),
        Test::new(
            "a_read_that_fails_after_a_refused_save_says_its_failure",
            refused_then_read_failed,
        ),
        Test::new(
            "text_typed_while_a_save_asks_the_file_is_saved_with_it",
            typed_while_asked,
        ),
        Test::new(
            "discard_changes_and_reload_asks_first_where_there_are_changes",
            reload_asked,
        ),
        Test::new(
            "save_a_copy_of_a_text_showing_codes_asks_and_cancel_writes_nothing",
            codes_copy_asked,
        ),
    ]
    .into_iter()
    .chain(restored_tests())
    .chain(moved_tests())
    .collect()
}

/// The tests of a file moved under its document.
fn moved_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_file_renamed_in_its_folder_is_not_saved_again_at_its_old_name",
            renamed,
        ),
        Test::new(
            "a_file_moved_out_and_back_under_another_name_is_found_by_its_identity",
            moved_unnamed,
        ),
        Test::new(
            "a_file_moved_to_another_folder_is_saved_anew_as_a_removed_one",
            moved_away,
        ),
        Test::new("the_document_s_own_saves_raise_no_move", own_saves_unmoved),
        Test::new(
            "discard_changes_and_reload_reads_a_moved_file_where_it_is_now",
            moved_reloaded,
        ),
        Test::new(
            "a_file_renamed_and_back_is_renamed_no_more_and_saved",
            renamed_back,
        ),
        Test::new(
            "a_file_renamed_twice_is_sought_under_its_newest_name",
            renamed_twice,
        ),
    ]
}

/// The tests of a draft restored over its file.
fn restored_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_draft_restored_over_a_file_changed_while_the_program_was_closed_is_not_saved_over_it",
            changed_while_closed,
        ),
        Test::new(
            "a_draft_restored_over_a_file_changed_since_it_was_left_is_marked_changed_and_not_saved_over_it",
            restored_over_change,
        ),
        Test::new(
            "a_draft_restored_over_its_file_as_it_was_left_saves_over_it",
            restored_unchanged,
        ),
        Test::new(
            "a_draft_restored_over_a_file_gone_since_it_was_left_is_marked_changed_and_saved_anew",
            restored_over_gone,
        ),
        Test::new(
            "a_draft_restored_over_another_file_of_the_same_time_and_size_is_not_saved_over_it",
            restored_over_replacement,
        ),
        Test::new(
            "a_draft_of_a_file_never_saved_saves_it_unless_another_program_made_it_since",
            restored_never_saved,
        ),
    ]
}

/// What the second writer, another program, writes into the file.
const SECOND_WRITER: &[u8] = b"Von einem anderen Programm geschrieben.\n";

/// Writes [`SECOND_WRITER`] into the file at `path` as another program
/// does, its modification time set apart from the time read -- the clock
/// may not have moved on since, and the stamp's entity tag is made of that
/// time -- before the file is closed.
fn second_write(path: &Path) {
    let mut file = std::fs::File::create(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::io::Write::write_all(&mut file, SECOND_WRITER)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    file.set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A file `name` opened in `window` from `directory`, "one" in it, and the
/// person's text typed after it, the cursor at its end.
fn edited(window: &Window, directory: &Path, name: &str, typed: &str) -> (Page, Document) {
    let (page, _) = opened(window, directory, name, b"one\n");
    let document = page.document();
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor(typed);
    (page, document)
}

/// Saves `page` by hand, as its Save does, and waits for the save:
/// whether it was saved.
fn saved_by_hand(page: &Page) -> bool {
    let saving = page.clone();
    completed("the save", async move { saving.save().await })
}

/// How many times a save was said to the journal as failed since the test
/// began: a refusal is said by the bar alone.
fn said_unsaved() -> usize {
    journal::count(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_SAVED))
}

/// Whether the info bar shows a file changed elsewhere with what a refused
/// save adds -- its sentence and Save a Copy -- or without it.
fn says_refused(page: &Page) -> bool {
    assert_eq!(info_shown(page).as_deref(), Some("changed"));
    let sentence = of_type::<gtk::Label>(page).into_iter().any(|label| {
        label.is_visible()
            && label.label().as_str()
                == "Your changes were not saved: another program changed the file since you opened or saved it."
    });
    let button = info_button(page, "page.save-as");
    assert_eq!(
        button.is_visible(),
        sentence,
        "the sentence without its act"
    );
    sentence
}

/// Names the file to save as `name` in GTK's file chooser, as a person
/// types it.
#[expect(
    deprecated,
    reason = "GTK's own file chooser, which the file dialog shows where no portal is, is named in only through its deprecated interface"
)]
fn name_in_chooser(chooser: &gtk::Window, name: &str) {
    chooser
        .clone()
        .downcast::<gtk::FileChooserDialog>()
        .unwrap_or_else(|_| panic!("not GTK's file chooser"))
        .set_current_name(name);
}

/// Answers Replace to the question GTK's file chooser asks before it
/// replaces a file, once it is shown -- a person presses only a button
/// they see -- and waits for the question to go.
fn replace_confirmed() {
    let replace = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|toplevel| toplevel.downcast::<gtk::Window>().ok())
            .filter(WidgetExt::is_visible)
            .find_map(|toplevel| {
                of_type::<gtk::Button>(&toplevel)
                    .into_iter()
                    .find(|button| {
                        button.label().as_deref() == Some("_Replace")
                            && button.is_mapped()
                            && button.is_sensitive()
                    })
                    .map(|button| (toplevel, button))
            })
    };
    until("the chooser asking before it replaces", || {
        replace().is_some()
    });
    let (question, button) = replace().unwrap_or_else(|| panic!("no question before replacing"));
    press_button(&button);
    until("the question answered", || !question.is_visible());
}

/// Verifies: M22.737. Technique: fault-injection, the second writer's
/// bytes put behind the editor's back and the save made at once, the main
/// loop not run between, so that the watch cannot tell the document first.
/// Oracle: specification (the port record's item 7: the file's bytes the
/// second writer's; the text, its blanks kept, still modified; the info
/// bar's state, sentence and buttons; no dialog over the window, and no
/// failure said to the journal).
///
/// Save over a file another program changed since it was read writes
/// nothing and edits nothing -- the blanks the settings trim stay, and no
/// byte order mark the settings ask for is put --, and a
/// second Save is refused alike; the info bar says the changes were not
/// saved, with Save a Copy beside Discard Changes and Reload, which reads
/// the second writer's text and ends the state.
fn saved_over_change_refused() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "shared.txt", "\nmine  ");
    page.page_settings()
        .set_property("trim-trailing-whitespace", true);
    assert!(
        document.trim_trailing_whitespace(),
        "the blanks would be trimmed"
    );
    document.set_byte_order_mark(Some(true));
    let path = scratch.path().join("shared.txt");
    second_write(&path);
    assert!(!document.externally_modified(), "the watch told it first");
    assert!(!saved_by_hand(&page), "a refused save was said to succeed");
    assert_eq!(
        bytes(&path),
        SECOND_WRITER,
        "written over the other program's"
    );
    assert_eq!(text_of(&document), "one\nmine  ", "a refused save edited");
    assert!(document.is_modified());
    assert!(document.overwrite_refused());
    assert!(says_refused(&page));
    assert!(window.visible_dialog().is_none(), "said as a failure");
    assert_eq!(said_unsaved(), 0, "said to the journal as a failure");
    assert!(!saved_by_hand(&page), "a second save was said to succeed");
    assert_eq!(bytes(&path), SECOND_WRITER);
    assert!(says_refused(&page));
    // The bar's own act reads the second writer's text, once the person
    // agreed to lose theirs.
    press_button(&info_button(&page, "page.discard-changes"));
    respond(&page_alert(&window), "_Discard");
    until("the file read again", || {
        text_of(&document) == "Von einem anderen Programm geschrieben." && !document.busy()
    });
    assert!(!document.overwrite_refused());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.737. Technique: scenario, through GTK's own file chooser,
/// which the file dialog shows where no portal is. Oracle: specification
/// (the bytes of both files; the document's file and info bar after).
///
/// Save a Copy, the refused bar's button, writes the person's text under
/// the name they give, the second writer's file left as it is, and the
/// document is the copy's from then on.
fn copied() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "shared.txt", "\nmine");
    let shared = scratch.path().join("shared.txt");
    second_write(&shared);
    assert!(!saved_by_hand(&page));
    assert!(says_refused(&page));
    press_button(&info_button(&page, "page.save-as"));
    let chooser = file_chooser(&window);
    name_in_chooser(&chooser, "copy.txt");
    press(&chooser, "_Save");
    let copy = gio::File::for_path(scratch.path().join("copy.txt"));
    until("the copy saved", || {
        document.file().is_some_and(|file| file.equal(&copy))
            && !document.is_modified()
            && !document.busy()
    });
    assert_eq!(bytes(&scratch.path().join("copy.txt")), b"one\nmine\n");
    assert_eq!(
        bytes(&shared),
        SECOND_WRITER,
        "the copy wrote over the file"
    );
    assert!(!document.overwrite_refused());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.737. Technique: scenario, through GTK's own file chooser,
/// which the file dialog shows where no portal is. Oracle: specification
/// (the file's bytes; the document's state and info bar after).
///
/// Save As to the file's own name -- the person's word, the file chooser
/// asking before it replaces the file -- writes their text over the second
/// writer's, where Save was refused.
fn replaced_by_word() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "own.txt", "\nmine");
    let own = scratch.path().join("own.txt");
    second_write(&own);
    assert!(!saved_by_hand(&page));
    assert_eq!(bytes(&own), SECOND_WRITER);
    let saving = saving_as(&page);
    let chooser = file_chooser(&window);
    name_in_chooser(&chooser, "own.txt");
    press(&chooser, "_Save");
    replace_confirmed();
    assert!(ended_slot("the save as", &saving), "the save as failed");
    assert_eq!(
        bytes(&own),
        b"one\nmine\n",
        "the person's word was not taken"
    );
    assert!(!document.is_modified());
    assert!(!document.overwrite_refused());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.737. Technique: scenario, the window closed with the
/// refused page behind another. Oracle: specification (the window still
/// listed; the page shown and its bar; its file's bytes; its text still
/// modified; no dialog over the window, and no failure said to the
/// journal).
///
/// The Save of the question before the window closes, over a file another
/// program changed, writes nothing and keeps the window open on that page,
/// which the person did not see, with its bar; no alert says it as a
/// failure.
fn refused_on_closing() {
    let scratch = scratch();
    let window = window();
    let (behind, document) = edited(&window, scratch.path(), "behind.txt", "\nmine");
    let (front, _) = edited(&window, scratch.path(), "front.txt", "\nalso");
    let path = scratch.path().join("behind.txt");
    second_write(&path);
    assert_eq!(window.visible_page().as_ref(), Some(&front));
    window.close();
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    until("the refused page shown", || {
        window.visible_page().as_ref() == Some(&behind) && document.overwrite_refused()
    });
    assert!(
        crate::windows().list().contains(&window),
        "the window closed"
    );
    assert_eq!(
        bytes(&path),
        SECOND_WRITER,
        "written over the other program's"
    );
    assert!(document.is_modified(), "the person's text was dropped");
    assert!(says_refused(&behind));
    assert!(window.visible_dialog().is_none(), "said as a failure");
    assert_eq!(said_unsaved(), 0, "said to the journal as a failure");
    for page in [behind, front] {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// Verifies: M22.737. Technique: partition, the file gone since its read.
/// Oracle: specification (the file's bytes; the document unmodified; no
/// bar).
///
/// A file another program removed since its read holds no other program's
/// text, and Save writes it anew, as upstream.
fn gone() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "gone.txt", "\nmine");
    let path = scratch.path().join("gone.txt");
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(saved_by_hand(&page), "the save was refused");
    assert_eq!(bytes(&path), b"one\nmine\n");
    assert!(!document.is_modified());
    assert!(!document.overwrite_refused());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.737. Technique: fault-injection, the file's folder
/// taken away and a file put in its place once the file was read, so that
/// the file's path names no file and asking it fails with that error
/// rather than "not found". Oracle: specification (no file at the path;
/// the alert and the journal's warning; the text still modified).
///
/// A save by hand that cannot ask whether another program changed the
/// file writes nothing and says the error in its alert and the journal. (A
/// folder that may not be searched is no such case: GIO answers the file's
/// query with no entity tag, which reads as changed.)
fn unaskable() {
    let scratch = scratch();
    let folder = scratch.path().join("folder");
    std::fs::create_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (page, document) = edited(&window, &folder, "asked.txt", "\nmine");
    std::fs::remove_file(folder.join("asked.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(&folder, b"").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!saved_by_hand(&page), "a save that could not ask succeeded");
    let dialog = page_alert(&window);
    assert_eq!(dialog.heading().as_deref(), Some("Failed to save document"));
    assert!(!dialog.body().is_empty());
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_SAVED));
    assert_eq!(failure.priority, Priority::Warning);
    respond(&dialog, "_Close");
    assert_eq!(bytes(&folder), b"", "written in the folder's place");
    assert!(document.is_modified());
    assert!(!document.overwrite_refused());
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737. Technique: state-transition, the watch's state of a
/// file changed elsewhere and then a refused save. Oracle: specification
/// (the info bar's sentence and buttons in each state).
///
/// A change the watch tells, before any save, shows the bar's state of a
/// file changed elsewhere with its one act, Discard Changes and Reload; a
/// Save then refused adds its sentence and Save a Copy.
fn watched() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "watched.txt", "\nmine");
    second_write(&scratch.path().join("watched.txt"));
    until("the change being noticed", || {
        document.externally_modified() && info_shown(&page).is_some()
    });
    assert!(!says_refused(&page), "refused before a save");
    assert!(!saved_by_hand(&page));
    assert!(says_refused(&page));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737. Technique: partition, a file not UTF-8 past the head
/// the loader would look at, read in the legacy encoding found for it.
/// Oracle: specification (the file's bytes; the info bar's state).
///
/// A file read in an encoding found for it keeps the file's entity tag as
/// any read does: Save writes it, and is refused once another program
/// changed it. Before block texteditorencodings such a file was read by
/// GtkSourceView's loader with escapes for the bytes of no encoding; it is
/// read whole in the encoding found now, so no escape is left to save.
fn found_saved_then_refused() {
    let scratch = scratch();
    let window = window();
    // Lines of 6,000 characters, within the line bound (R12.7).
    let mut contents = [b"ascii ".repeat(1000), b"\n".to_vec()].concat().repeat(4);
    contents.extend_from_slice(b"\ncaf\xe9\n");
    let path = scratch.path().join("mixed.txt");
    std::fs::write(&path, &contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    windows().open(&window, &gio::File::for_path(&path), None);
    until("the reading", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            !document.busy() && document.char_count() > 0
        })
    });
    let page = page(&window);
    let document = page.document();
    assert!(
        !document.shows_codes(),
        "a text of one encoding shown as codes"
    );
    document.place_cursor(&document.start_iter());
    document.insert_at_cursor("typed ");
    assert!(saved_by_hand(&page), "the save was refused");
    assert!(bytes(&path).starts_with(b"typed ascii ascii "));
    assert!(!document.is_modified());
    document.insert_at_cursor("again ");
    second_write(&path);
    assert!(!saved_by_hand(&page), "a refused save was said to succeed");
    assert_eq!(bytes(&path), SECOND_WRITER);
    assert!(says_refused(&page));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737. Technique: partition, a file named on the command
/// line that is not there yet. Oracle: specification (the file's bytes).
///
/// The document of a file not there yet saves itself into it: a file that
/// was not there when it was read and is not there now is unchanged.
fn missing_autosaved() {
    let scratch = scratch();
    let window = window();
    autosave(true);
    let path = scratch.path().join("new.txt");
    let file = gio::File::for_path(&path);
    windows().open(&window, &file, None);
    until("the document opening", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.file().is_some_and(|shown| shown.equal(&file)) && !document.busy()
        })
    });
    let document = page(&window).document();
    document.insert_at_cursor("new");
    window.notify("is-active");
    until("the document saving itself", || {
        path.exists() && !document.is_modified() && !document.busy()
    });
    assert_eq!(bytes(&path), b"new\n");
    assert!(!document.externally_modified());
    window.destroy();
    fresh_settings();
}

/// Verifies: M22.737, R9.5. Technique: partition, English and German.
/// Oracle: approved (`tests/golden/overwrite-refused` and
/// `tests/golden/overwrite-refused-german`).
///
/// The refused save's bar in English and in German, drawn, and its text
/// named to a screen reader: the bar alone, whose words are the
/// requirement, not the text beneath it.
fn refused_bar_drawn() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (locale, topic) in [
        (Path::new(program::LOCALE_DIRECTORY), "overwrite-refused"),
        (compiled.path(), "overwrite-refused-german"),
    ] {
        application::PROGRAM.translate_from(locale);
        let scratch = scratch();
        let window = window();
        let (page, document) = edited(&window, scratch.path(), "shared.txt", "\nmine");
        second_write(&scratch.path().join("shared.txt"));
        assert!(!saved_by_hand(&page));
        until("the bar revealed", || {
            of_type::<gtk::Revealer>(&page)
                .iter()
                .any(gtk::Revealer::is_child_revealed)
        });
        let bar = info_stack(&page)
            .visible_child()
            .unwrap_or_else(|| panic!("the info bar shows nothing"));
        drawn_and_named(&bar, topic);
        document.set_modified(false);
        window.destroy();
    }
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
}

/// Verifies: M22.737, finding 2 of the review of editorsaveguard.
/// Technique: state-transition -- a save refused, the file then removed by
/// the other program, and Discard Changes and Reload pressed. Oracle:
/// specification (the read's failure said by the bar, the refusal ended
/// with the text it was of).
///
/// A read that fails after a refused save -- the file gone, say -- is said
/// by the bar's state of a failed read, with its error, not hidden under
/// the refusal's.
fn refused_then_read_failed() {
    let scratch = scratch();
    let window = window();
    let (page, document) = edited(&window, scratch.path(), "removed.txt", "\nmine");
    let path = scratch.path().join("removed.txt");
    second_write(&path);
    assert!(!saved_by_hand(&page));
    assert!(says_refused(&page));
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    press_button(&info_button(&page, "page.discard-changes"));
    respond(&page_alert(&window), "_Discard");
    until("the read failed", || {
        document.read_failed() && !document.busy()
    });
    assert!(
        !document.overwrite_refused(),
        "the refusal outlived its text"
    );
    assert_eq!(info_shown(&page).as_deref(), Some("failed"));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737, finding 4 of the review of editorsaveguard.
/// Technique: timing -- text typed once a save by hand began, while it
/// asks the file whether another program changed it, before the file is
/// written. Oracle: specification (the file's bytes hold the text typed;
/// the document saved, no draft due).
///
/// Text typed while a save asks the file is written with the rest: the
/// document is saved, not left modified.
fn typed_while_asked() {
    let scratch = scratch();
    let window = window();
    let (_page, document) = edited(&window, scratch.path(), "asked.txt", "\nsaved");
    let saving = started({
        let document = document.clone();
        async move { document.save(None).await }
    });
    // Busy from the save's start, which asks the file before it awaits
    // anything else: the answer comes on a later turn of the main loop.
    until_undrained("the save begun", || document.busy());
    document.insert_at_cursor(" typed");
    ended_slot("the save", &saving).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        bytes(&scratch.path().join("asked.txt")),
        b"one\nsaved typed\n"
    );
    assert!(
        !document.is_modified(),
        "text the save wrote is marked unsaved"
    );
    assert!(!document.needs_draft(), "text saved is due a draft");
    window.destroy();
}

/// A page of `window` of a draft of `text` restored over the file at
/// `path`, of which the session listed `stamp` -- the file as the person
/// left it -- and read, as the session restores it.
fn restored_over(
    window: &Window,
    path: &Path,
    text: &str,
    stamp: Option<String>,
) -> (Page, Document) {
    let drafts = path
        .parent()
        .unwrap_or_else(|| panic!("a file of no folder"))
        .join("drafts");
    let id = draft_of(&drafts, text);
    let document = Document::restored(&drafts, &id, Some(&gio::File::for_path(path)), stamp);
    let page = added(window, &document);
    loaded(&document);
    (page, document)
}

/// Verifies: M22.737, the ruling on finding 3 of the review of
/// editorsaveguard. Technique: scenario -- a file edited, the program quit
/// with its page kept, the file written by another program while the
/// program is closed, the program started again and Save pressed. Oracle:
/// specification (the draft listed with the file's stamp at the quit; the
/// restored page told changed; Save refused, the other program's bytes
/// kept, the person's text still there and nothing said to the journal).
///
/// A file another program changed while the program was closed -- a
/// package update over a configuration file -- is not written over by the
/// Save of the draft restored over it: the person is asked as for a file
/// changed while it is open, and in no second dialog.
fn changed_while_closed() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("settings.conf");
    std::fs::write(&path, b"one\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let windows = own(&kept, true, true);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    windows.open(&newest(&windows), &gio::File::for_path(&path), None);
    until("the file open", || read_file(&windows, &path).is_some());
    let document = read_file(&windows, &path).unwrap_or_else(|| panic!("no document"));
    document.place_cursor(&document.end_iter());
    document.insert_at_cursor("\nmine");
    let id = document.draft_id();
    let stamp = document.stamp();
    assert!(stamp.is_some(), "the file read keeps no stamp");
    windows.quit();
    until("the session written at the quit", || {
        read_state(&kept).is_some_and(|state| {
            state.shutdown
                && state.drafts.iter().any(|draft| {
                    draft.id.as_str() == id
                        && draft.stamp.as_ref().map(Stamp::as_str) == stamp.as_deref()
                })
        })
    });
    session_ended(&windows);
    second_write(&path);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the draft restored", || {
        page_of_file(&windows, &path).is_some_and(|page| {
            let document = page.document();
            !document.busy() && text_of(&document) == "one\nmine"
        })
    });
    let page = page_of_file(&windows, &path).unwrap_or_else(|| panic!("no page"));
    let restored = page.document();
    assert!(restored.was_restored());
    assert!(
        restored.externally_modified(),
        "the change while closed was not told"
    );
    assert!(!says_refused(&page), "refused before a save");
    assert!(!saved_by_hand(&page), "the save wrote over the change");
    assert_eq!(bytes(&path), SECOND_WRITER);
    assert!(says_refused(&page));
    assert!(restored.is_modified(), "the person's text was dropped");
    assert!(
        newest(&windows).visible_dialog().is_none(),
        "a second dialog"
    );
    assert_eq!(said_unsaved(), 0, "said to the journal as a failure");
    session_ended(&windows);
}

/// Verifies: M22.737, the ruling on finding 3 of the review. Technique:
/// partition -- the file written by another program after the stamp the
/// session listed. Oracle: specification (the bar of a file changed while
/// open; Save refused, the other program's bytes kept).
///
/// A draft restored over a file changed since the person left it is told
/// as a file changed while it is open, and Save is refused over it.
fn restored_over_change() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("changed.txt");
    std::fs::write(&path, b"one\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let stamp = file_stamp(&path);
    second_write(&path);
    let (page, document) = restored_over(&window, &path, "one\nmine\n", stamp);
    assert!(document.externally_modified(), "the change was not told");
    assert!(!says_refused(&page), "refused before a save");
    assert!(!saved_by_hand(&page), "the save wrote over the change");
    assert_eq!(bytes(&path), SECOND_WRITER);
    assert!(says_refused(&page));
    assert_eq!(text_of(&document), "one\nmine");
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737, the ruling on finding 3 of the review. Technique:
/// partition -- the file as the session listed it. Oracle: specification
/// (the bar of restored changes; Save writes the draft's text).
///
/// A draft restored over its file as the person left it is no change of
/// another program's: Save writes it.
fn restored_unchanged() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("left.txt");
    std::fs::write(&path, b"one\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let (page, document) = restored_over(&window, &path, "one\nmine\n", file_stamp(&path));
    assert!(
        !document.externally_modified(),
        "the file left was told changed"
    );
    assert_eq!(info_shown(&page).as_deref(), Some("restored-file"));
    assert!(saved_by_hand(&page), "the save was refused");
    assert_eq!(bytes(&path), b"one\nmine\n");
    assert!(!document.is_modified());
    window.destroy();
}

/// Verifies: M22.737, the ruling on finding 3 of the review. Technique:
/// partition -- the file removed after the stamp the session listed.
/// Oracle: specification (the bar of a file changed while open, as the
/// watch tells a file removed; Save writes the file anew, as for a file
/// removed while it is open).
///
/// A draft restored over a file gone since the person left it is told,
/// and Save writes the file anew: it holds no other program's text.
fn restored_over_gone() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("removed.txt");
    std::fs::write(&path, b"one\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let stamp = file_stamp(&path);
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (page, document) = restored_over(&window, &path, "one\nmine\n", stamp);
    assert!(document.externally_modified(), "the removal was not told");
    assert!(saved_by_hand(&page), "the save was refused");
    assert_eq!(bytes(&path), b"one\nmine\n");
    assert!(!document.externally_modified());
    window.destroy();
}

/// Verifies: M22.737, the ruling on finding 3 of the review. Technique:
/// fault-injection -- another file of the same size given the file's
/// modification time, linked in its place while both are there (so that
/// it cannot have the inode of the file it replaces), the file then
/// removed. Oracle: specification (the file's time and size the same,
/// its inode another; the change told and Save refused).
///
/// A draft restored over another file put in its file's place is told
/// changed, though that file has the time and size the file had.
fn restored_over_replacement() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("replaced.txt");
    std::fs::write(&path, b"one\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let stamp = file_stamp(&path);
    let before = std::fs::metadata(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let other = scratch.path().join("other.txt");
    std::fs::write(&other, b"two\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    before
        .modified()
        .and_then(|time| {
            std::fs::File::options()
                .write(true)
                .open(&other)?
                .set_modified(time)
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_testkit::links::hard(&other, &path).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_file(&other).unwrap_or_else(|error| panic!("{}", said(&error)));
    let after = std::fs::metadata(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(after.len(), before.len());
    assert_eq!(after.modified().ok(), before.modified().ok());
    assert_ne!(after.ino(), before.ino());
    let (page, document) = restored_over(&window, &path, "one\nmine\n", stamp);
    assert!(
        document.externally_modified(),
        "the replacement was not told"
    );
    assert!(!saved_by_hand(&page), "the save wrote over the replacement");
    assert_eq!(bytes(&path), b"two\n");
    assert!(says_refused(&page));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.737, the ruling on finding 3 of the review. Technique:
/// partition -- a draft of a file named but never saved, of which the
/// session listed no stamp: the file still not there, and a file another
/// program made at its name since. Oracle: specification (nothing told and
/// the file written; the file made told and not written over).
///
/// A draft of a file never saved is saved into it where it is still not
/// there; a file another program made there since is told, and not
/// written over.
fn restored_never_saved() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("never.txt");
    let (page, document) = restored_over(&window, &path, "mine\n", None);
    assert!(
        !document.externally_modified(),
        "a file still not there was told"
    );
    assert!(saved_by_hand(&page), "the save was refused");
    assert_eq!(bytes(&path), b"mine\n");
    let made = scratch.path().join("made.txt");
    std::fs::write(&made, SECOND_WRITER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (page, document) = restored_over(&window, &made, "mine\n", None);
    assert!(document.externally_modified(), "the file made was not told");
    assert!(!saved_by_hand(&page), "the save wrote over the file made");
    assert_eq!(bytes(&made), SECOND_WRITER);
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.833, R23.8. Technique: state-transition -- a typed line,
/// another program's write, the bar's act answered Cancel, then Discard; a file
/// with no change of the person's, the act taken through the page's action.
/// Oracle: specification (the question's words, default and answers; the text
/// and the file's bytes after each).
///
/// The changed bar's Discard Changes and Reload asks the one question the
/// menu's Discard Changes asks, Cancel its default (clarity round 79, SV79-6:
/// it discarded a typed line unasked): Cancel keeps the typed line and the bar,
/// no save is written while it is asked, and Discard reads the other program's
/// text; a text with nothing to lose is read again at once.
fn reload_asked() {
    let scratch = scratch();
    let window = window();
    let settings = autosave(true);
    let (page, document) = edited(&window, scratch.path(), "brief.txt", "\nmine");
    let path = scratch.path().join("brief.txt");
    second_write(&path);
    until("the change being noticed", || {
        document.externally_modified() && info_shown(&page).as_deref() == Some("changed")
    });
    press_button(&info_button(&page, "page.discard-changes"));
    let question = alert(&window);
    assert_eq!(
        question.heading().as_deref(),
        Some("Discard Changes to \u{201c}brief.txt\u{201d}?")
    );
    assert_eq!(
        question.body().as_str(),
        "Unsaved changes will be permanently lost."
    );
    assert_eq!(question.default_response().as_deref(), Some("cancel"));
    // No save while the person is asked: past twice the automatic save's
    // pause, the file holds the other program's bytes still -- held by the
    // question (`Page::hold_autosave`) and by the change the bar tells,
    // over which no save by itself is made.
    ran_for(
        std::time::Duration::from_secs(u64::from(
            settings.uint(atomos_text_editor::settings::keys::AUTO_SAVE_DELAY),
        )) * 2,
    );
    assert_eq!(bytes(&path), SECOND_WRITER, "saved while asked");
    respond(&question, "_Cancel");
    assert_eq!(text_of(&document), "one\nmine", "Cancel discarded the text");
    assert!(document.is_modified());
    assert_eq!(info_shown(&page).as_deref(), Some("changed"));
    press_button(&info_button(&page, "page.discard-changes"));
    respond(&alert(&window), "_Discard");
    until("the file read again", || {
        text_of(&document) == "Von einem anderen Programm geschrieben." && !document.busy()
    });
    assert!(!document.is_modified());
    assert_eq!(info_shown(&page), None);
    // Nothing of the person's to lose: read again at once.
    std::fs::write(&path, b"third\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the second change being noticed", || {
        document.externally_modified()
    });
    crate::activate(&page, "page.discard-changes");
    assert!(
        window.visible_dialog().is_none(),
        "asked with nothing to lose"
    );
    until("the file read at once", || {
        text_of(&document) == "third" && !document.busy()
    });
    window.destroy();
    fresh_settings();
}

/// Verifies: M22.833. Technique: scenario, through GTK's own file chooser.
/// Oracle: specification (`Page::codes_saved_as_asked`: its words, Cancel its
/// default; the folder's files after).
///
/// Save a Copy of a text that shows bytes as their codes asks whether the codes
/// are saved as text, Cancel the default, and Cancel writes no copy and leaves
/// the file as it was (the coordinator's addendum of 2027-01-01: QA found the
/// question untested).
fn codes_copy_asked() {
    let scratch = scratch();
    let window = window();
    let original = b"\xef\xbb\xbfcaf\xe9\x00\n";
    let (page, _) = opened(&window, scratch.path(), "marked.txt", original);
    let document = page.document();
    assert!(document.shows_codes());
    press_button(&info_button(&page, "page.save-as"));
    let chooser = file_chooser(&window);
    name_in_chooser(&chooser, "copy.txt");
    press(&chooser, "_Save");
    let question = alert(&window);
    assert_eq!(
        question.heading().as_deref(),
        Some("Save the Codes as Text?")
    );
    assert_eq!(question.default_response().as_deref(), Some("cancel"));
    assert_eq!(question.close_response().as_str(), "cancel");
    respond(&question, "_Cancel");
    // A write Cancel let through is begun by the answer itself, the
    // document busy from then (`Document::save`): it is seen once what the
    // answer made ready has run.
    drained();
    assert!(!document.busy());
    assert!(
        !scratch.path().join("copy.txt").exists(),
        "a copy was written"
    );
    assert_eq!(bytes(&scratch.path().join("marked.txt")), original);
    assert!(
        document
            .file()
            .is_some_and(|file| file.equal(&gio::File::for_path(scratch.path().join("marked.txt")))),
        "the document is the copy's"
    );
    window.destroy();
}

/// The changed bar's sentence that the file was renamed, where it shows one.
fn renamed_said(page: &Page) -> Option<String> {
    assert_eq!(info_shown(page).as_deref(), Some("changed"));
    of_type::<gtk::Label>(page)
        .into_iter()
        .filter(WidgetExt::is_visible)
        .map(|label| label.label().to_string())
        .find(|label| label.starts_with("The file was renamed to "))
}

/// The names of the files in `folder`, in order.
fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// A folder of the scratch directory `scratch` of the test's own, so that
/// the moves are the only files in it.
fn folder_in(scratch: &Path) -> std::path::PathBuf {
    let folder = scratch.join("folder");
    std::fs::create_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    folder
}

/// Moves what is at `from` to `to` as another program renames a file, by the
/// one sanctioned move, never over anything already at `to`.
fn moved_by_hand(from: &Path, to: &Path) {
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    moved(Name::path(from), Name::path(to), Existing::Refused)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Verifies: M22.833. Technique: scenario -- another program renames the file
/// within its folder; Save; Save a Copy. Oracle: specification (the folder's
/// files and their bytes; the document's state and bar).
///
/// A file renamed within its folder is told renamed, naming its new name; Save
/// writes nothing, the renamed file the one file there, with its own bytes, the
/// text still modified; Save a Copy writes the person's text under the name
/// they give (clarity round 57, V57-4: Save wrote a renamed file anew under its
/// old name, the person left with two files, told nothing).
fn renamed() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    moved_by_hand(&folder.join("alt.txt"), &folder.join("neu.txt"));
    // The folder searchable but not readable: the new name is known by the
    // watch's rename alone, not by a search of the folder.
    set_mode(&folder, 0o300);
    until("the rename being noticed", || {
        document
            .renamed_to()
            .is_some_and(|renamed| renamed.equal(&gio::File::for_path(folder.join("neu.txt"))))
            && info_shown(&page).is_some()
    });
    assert_eq!(
        renamed_said(&page).as_deref(),
        Some("The file was renamed to \u{201c}neu.txt\u{201d} by another program.")
    );
    assert!(
        !of_type::<gtk::Label>(&page)
            .iter()
            .any(|label| label.is_visible()
                && label.label() == "The file has been changed by another program."),
        "said changed as well as renamed"
    );
    assert!(
        !saved_by_hand(&page),
        "a save over a renamed file succeeded"
    );
    set_mode(&folder, 0o700);
    assert_eq!(names_in(&folder), ["neu.txt"]);
    assert_eq!(bytes(&folder.join("neu.txt")), b"one\n");
    assert!(document.is_modified());
    assert!(says_refused(&page));
    assert!(renamed_said(&page).is_some(), "the refusal hid the rename");
    assert_eq!(page.title(), "alt.txt", "the rename was followed");
    press_button(&info_button(&page, "page.save-as"));
    let chooser = file_chooser(&window);
    name_in_chooser(&chooser, "copy.txt");
    press(&chooser, "_Save");
    let copy = gio::File::for_path(folder.join("copy.txt"));
    until("the copy saved", || {
        document.file().is_some_and(|file| file.equal(&copy))
            && !document.is_modified()
            && !document.busy()
    });
    assert_eq!(bytes(&folder.join("copy.txt")), b"one\nmine\n");
    assert_eq!(names_in(&folder), ["copy.txt", "neu.txt"]);
    assert_eq!(document.renamed_to(), None);
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.833. Technique: fault-injection -- the file moved out of its
/// folder and back in under another name, of which the watch names no place.
/// Oracle: specification (the folder's files; the document's state).
///
/// A file that comes back to its folder under another name by moves no event
/// names is found by its device and inode, and Save writes nothing.
fn moved_unnamed() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    let outside = scratch.path().join("outside.txt");
    moved_by_hand(&folder.join("alt.txt"), &outside);
    moved_by_hand(&outside, &folder.join("neu.txt"));
    assert!(!saved_by_hand(&page), "a save over a moved file succeeded");
    assert_eq!(names_in(&folder), ["neu.txt"]);
    assert!(
        document
            .renamed_to()
            .is_some_and(|moved| moved.equal(&gio::File::for_path(folder.join("neu.txt")))),
        "{:?}",
        document.renamed_to().map(|moved| moved.uri())
    );
    assert!(says_refused(&page));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.833, M22.737. Technique: partition -- a move to another
/// folder, as to the trash. Oracle: specification (the file written anew with
/// the person's text).
///
/// A file moved to another folder is no file of its folder under another name:
/// it is gone, and Save writes it anew, as a removed file.
fn moved_away() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    let trash = scratch.path().join("trash");
    std::fs::create_dir(&trash).unwrap_or_else(|error| panic!("{}", said(&error)));
    moved_by_hand(&folder.join("alt.txt"), &trash.join("alt.txt"));
    assert!(saved_by_hand(&page), "the save was refused");
    assert_eq!(bytes(&folder.join("alt.txt")), b"one\nmine\n");
    assert_eq!(bytes(&trash.join("alt.txt")), b"one\n");
    assert!(!document.is_modified());
    assert_eq!(document.renamed_to(), None);
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// Verifies: M22.833. Technique: scenario, two saves of the document's own,
/// each through GIO's temporary file renamed onto the file, with the watch's
/// events run between. Oracle: specification (no change or move told).
///
/// The document's own saves, which rename a temporary file onto its name, raise
/// no move and no change: a rename onto the document's name is a change, told
/// by the stamps, not a move.
fn own_saves_unmoved() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    // A watch of the test's own, as the document's watches, made after it:
    // GIO hands each event to the document's first.
    let file = gio::File::for_path(folder.join("alt.txt"));
    let watch = file
        .monitor_file(
            gio::FileMonitorFlags::WATCH_HARD_LINKS | gio::FileMonitorFlags::WATCH_MOVES,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let events = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    watch.connect_changed({
        let events = std::rc::Rc::clone(&events);
        move |_, _, _, _| events.set(events.get() + 1)
    });
    for typed in ["\nmore", "\nand more"] {
        document.insert_at_cursor(typed);
        let before = events.get();
        assert!(saved_by_hand(&page), "the save was refused");
        // The save's events reached the document's watch, and its check's
        // query, asked before this one, has answered.
        until("the save's events", || events.get() > before);
        completed(
            "a query after the watch's",
            file.query_info_future(
                "etag::value",
                gio::FileQueryInfoFlags::NONE,
                glib::Priority::DEFAULT,
            ),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(document.renamed_to(), None);
        assert!(!document.externally_modified());
        assert_eq!(info_shown(&page), None);
    }
    assert_eq!(names_in(&folder), ["alt.txt"]);
    window.destroy();
}

/// Verifies: M22.833. Technique: partition -- the file renamed, then the bar's
/// Discard Changes and Reload answered Discard: a file in UTF-8, which
/// GtkSourceView's loader reads, and one in the legacy set, read converted;
/// then another program's write to the new name. Oracle: specification (the
/// text and file of the document after; the change told).
///
/// Discard Changes and Reload after a rename reads the file under its new
/// name, which is the document's from then on, watched there, whichever way
/// its bytes are read.
fn moved_reloaded() {
    // Each file's bytes, its text, and the bar it shows once read: the
    // legacy set's read is said by the encoding bar.
    for (contents, read, bar) in [
        (&b"one\n"[..], "one", None),
        (&b"caf\xe9\n"[..], "caf\u{e9}", Some("encoding")),
    ] {
        let scratch = scratch();
        let folder = folder_in(scratch.path());
        let window = window();
        let (page, _) = opened(&window, &folder, "alt.txt", contents);
        let document = page.document();
        assert_eq!(text_of(&document), read);
        document.place_cursor(&document.end_iter());
        document.insert_at_cursor("mine");
        moved_by_hand(&folder.join("alt.txt"), &folder.join("neu.txt"));
        until("the rename being noticed", || {
            document.renamed_to().is_some()
        });
        press_button(&info_button(&page, "page.discard-changes"));
        respond(&alert(&window), "_Discard");
        let renamed = gio::File::for_path(folder.join("neu.txt"));
        until("the renamed file read", || {
            document.file().is_some_and(|file| file.equal(&renamed)) && !document.busy()
        });
        assert_eq!(text_of(&document), read);
        assert!(!document.is_modified());
        assert_eq!(document.renamed_to(), None);
        assert_eq!(info_shown(&page).as_deref(), bar);
        assert_eq!(page.title(), "neu.txt");
        second_write(&folder.join("neu.txt"));
        until("the change under the new name being told", || {
            document.externally_modified() && info_shown(&page).as_deref() == Some("changed")
        });
        window.destroy();
    }
}

/// Verifies: M22.833. Technique: scenario -- the file renamed, noticed; renamed
/// again by the other program, which the watch of the old name does not see;
/// Save. Oracle: specification (the folder's files; the bar's new name).
///
/// A file renamed twice is sought under its newest name: the name the watch
/// was told is tried first and, holding no such file, the folder is searched;
/// Save writes nothing, and the bar names the newest name.
fn renamed_twice() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    moved_by_hand(&folder.join("alt.txt"), &folder.join("neu.txt"));
    until("the rename being noticed", || {
        document
            .renamed_to()
            .is_some_and(|renamed| renamed.equal(&gio::File::for_path(folder.join("neu.txt"))))
    });
    moved_by_hand(&folder.join("neu.txt"), &folder.join("drei.txt"));
    assert!(
        !saved_by_hand(&page),
        "a save over a renamed file succeeded"
    );
    assert_eq!(names_in(&folder), ["drei.txt"]);
    assert_eq!(bytes(&folder.join("drei.txt")), b"one\n");
    assert!(
        document
            .renamed_to()
            .is_some_and(|renamed| renamed.equal(&gio::File::for_path(folder.join("drei.txt")))),
        "{:?}",
        document.renamed_to().map(|renamed| renamed.uri())
    );
    assert_eq!(
        renamed_said(&page).as_deref(),
        Some("The file was renamed to \u{201c}drei.txt\u{201d} by another program.")
    );
    assert!(says_refused(&page));
    document.set_modified(false);
    window.destroy();
}

/// Verifies: M22.833. Technique: state-transition -- the file renamed, then
/// renamed back by the other program; Save. Oracle: specification (the
/// document's state, the bar's sentence, the file's bytes).
///
/// A file renamed and then given its name again is renamed no more: the bar
/// names no new name, and Save, the file as it was read, writes the person's
/// text.
fn renamed_back() {
    let scratch = scratch();
    let folder = folder_in(scratch.path());
    let window = window();
    let (page, document) = edited(&window, &folder, "alt.txt", "\nmine");
    moved_by_hand(&folder.join("alt.txt"), &folder.join("neu.txt"));
    until("the rename being noticed", || {
        document.renamed_to().is_some()
    });
    moved_by_hand(&folder.join("neu.txt"), &folder.join("alt.txt"));
    until("the name given back being noticed", || {
        document.renamed_to().is_none()
    });
    assert_eq!(renamed_said(&page), None);
    assert!(
        saved_by_hand(&page),
        "a save over the file as it was read was refused"
    );
    assert_eq!(names_in(&folder), ["alt.txt"]);
    assert_eq!(bytes(&folder.join("alt.txt")), b"one\nmine\n");
    assert_eq!(info_shown(&page), None);
    window.destroy();
}
