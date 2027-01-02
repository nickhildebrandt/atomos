// SPDX-License-Identifier: GPL-3.0-or-later

//! A page and its document, as a person meets them: the info bar's states
//! and their buttons (a load that failed, characters no encoding read, a
//! restored draft, restored changes of a file); saving, through the file
//! dialog, into a folder that refuses it and while text is typed; changes
//! discarded and files read again in an encoding named; drafts written and
//! discarded; titles and folders; the cursor placed at a visual column;
//! the page's actions; the position shown after a jump; and the page's
//! settings, every property and the layer that answers it.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_testkit::chooser::Chooser;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{completed, ran_for};
use atomos_drafts::{Confirmation, Ending};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_SAVED;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::Document;
use atomos_text_editor::language_dialog::LanguageDialog;
use atomos_text_editor::language_dialog::row::Row as LanguageRow;
use atomos_text_editor::page::{self, Page};
use atomos_text_editor::page_settings::{self, PageSettings};
use atomos_text_editor::position_label::PositionLabel;
use atomos_text_editor::settings::keys as setting;
use atomos_text_editor::style;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::session::Language;
use atomos_text_editor_model::settings::{Settings, Source};
use sourceview5::prelude::*;

use super::{
    activate, at, descendants, draft_at, draft_held, drained, fresh_settings, half_read, of_type,
    opened, page, respond, said, scratch, session, text_of, until, window, windows,
};

/// The tests of this part.
pub(super) fn page_tests() -> Vec<Test> {
    let mut tests = paged_document_tests();
    tests.extend(saving_tests());
    tests.extend(page_itself_tests());
    tests
}

/// The tests of saving the document of a page.
fn saving_tests() -> Vec<Test> {
    vec![
        Test::new(
            "restored_changes_of_a_file_are_saved_over_it",
            restored_saved,
        ),
        Test::new(
            "a_save_the_folder_refuses_is_said_and_written_as_no_one_else",
            refused_save,
        ),
        Test::new(
            "a_busy_page_saves_only_before_closing_and_a_draft_without_a_file_nothing",
            unsaved_restored,
        ),
        Test::new(
            "text_typed_while_the_file_is_written_stays_modified_and_due",
            typed_during_save,
        ),
        Test::new(
            "save_as_writes_where_the_dialog_says_with_its_line_ends_and_encoding",
            save_as,
        ),
        Test::new(
            "a_save_as_answered_while_the_page_is_read_waits_for_the_read",
            save_as_waits,
        ),
        Test::new(
            "a_save_as_and_a_save_before_closing_ask_before_an_encoding_too_small",
            unencodable_asked_by_every_save,
        ),
        Test::new(
            "a_save_as_answered_with_the_root_folder_fails_and_keeps_the_last_folder",
            saved_as_root,
        ),
    ]
}

/// The tests of the document in its page: the info bar, saving, reading
/// again, drafts, titles and the cursor.
fn paged_document_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_failed_load_is_said_kept_from_editing_and_retried",
            failed_load_is_said,
        ),
        Test::new(
            "a_long_path_in_a_failure_wraps_inside_the_window",
            long_failure,
        ),
        Test::new(
            "bytes_no_legacy_set_reads_are_read_in_latin_1_and_read_in_another",
            fallback,
        ),
        Test::new(
            "a_file_read_in_a_named_encoding_keeps_its_line_ends",
            converted,
        ),
        Test::new(
            "a_reload_that_fails_is_said_and_a_draft_has_none",
            failed_reloads,
        ),
        Test::new(
            "a_reload_keeps_the_cursor_where_the_text_allows",
            reload_cursor,
        ),
        Test::new("a_restored_draft_is_said_and_dismissed", restored_draft),
        Test::new(
            "restored_changes_of_a_file_are_discarded_after_asking",
            restored_discarded,
        ),
        Test::new(
            "a_missing_file_opens_empty_and_a_draft_without_one_reads_nothing",
            missing,
        ),
        Test::new(
            "a_language_remembered_is_restored_with_its_file",
            syntax_restored,
        ),
        Test::new(
            "a_chosen_language_names_suggests_and_is_remembered",
            language_chosen_names_page,
        ),
        Test::new(
            "a_language_is_chosen_for_a_page_outside_a_session",
            language_without_session,
        ),
        Test::new("drafts_and_files_are_titled_and_placed", titles),
        Test::new(
            "the_cursor_is_placed_at_the_visual_column_the_label_counts",
            visual_column,
        ),
        Test::new(
            "standard_input_no_encoding_reads_is_said",
            unreadable_stream,
        ),
        Test::new(
            "drafts_are_written_one_after_another_and_discarded",
            drafts_written,
        ),
        Test::new(
            "a_draft_that_cannot_be_written_is_said_to_every_writer",
            draft_unwritten,
        ),
        Test::new(
            "a_draft_discarded_while_written_does_not_come_back",
            discarded_while_written,
        ),
        Test::new("a_document_of_the_program_s_resources_is_read", resource),
    ]
}

/// The tests of the page's actions, its position label and its settings.
fn page_itself_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_page_copies_zooms_searches_and_names_its_language",
            page_actions,
        ),
        Test::new(
            "a_page_outside_a_window_prints_nothing",
            print_without_window,
        ),
        Test::new(
            "the_position_is_shown_again_after_a_jump_and_fades",
            position_label,
        ),
        Test::new(
            "a_position_label_ends_while_it_waits_and_after_it_faded",
            position_label_released,
        ),
        Test::new(
            "every_page_setting_is_written_read_and_its_source_told",
            every_setting,
        ),
        Test::new("modelines_and_editorconfig_files_set_the_page", discovered),
        Test::new("page_settings_end_with_their_pending_reads", released),
        Test::new("the_page_s_font_follows_the_desktop_s", system_font),
    ]
}

/// How long a test lets a pending read of the modelines run out: twice
/// the pause the page settings wait.
const PAUSE: Duration = page_settings::MODELINE_PAUSE.saturating_mul(2);

/// Sets the permission bits of `path`.
pub(super) fn set_mode(path: &Path, mode: u32) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a file or folder of the test's own scratch tree"
    )]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
}

/// A directory whose permissions a test took away, given back when the
/// test ends, failed or not, so that its scratch directory is removed.
struct Withheld(PathBuf);

impl Withheld {
    /// Takes `path`'s permissions away, leaving `mode`.
    fn new(path: &Path, mode: u32) -> Self {
        set_mode(path, mode);
        Self(path.to_owned())
    }
}

impl Drop for Withheld {
    fn drop(&mut self) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own folder, opened again for removal"
        )]
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// What a future gives, once it ended.
pub(super) type Slot<T> = Rc<RefCell<Option<T>>>;

/// Starts `future` on the main loop.
pub(super) fn started<T: 'static>(future: impl Future<Output = T> + 'static) -> Slot<T> {
    let slot: Slot<T> = Rc::new(RefCell::new(None));
    let given = slot.clone();
    glib::spawn_future_local(async move {
        let value = future.await;
        given.replace(Some(value));
    });
    slot
}

/// What the future of `slot` gave, once it ended.
pub(super) fn ended_slot<T>(what: &str, slot: &Slot<T>) -> T {
    until(what, || slot.borrow().is_some());
    slot.take().unwrap_or_else(|| panic!("{what} gave nothing"))
}

/// The page of `document`, added to `window` and shown.
pub(super) fn added(window: &Window, document: &Document) -> Page {
    let page = Page::new(document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    drained();
    page
}

/// The info bar's stack of states.
pub(super) fn info_stack(page: &Page) -> adw::ViewStack {
    of_type::<adw::ViewStack>(page)
        .into_iter()
        .find(|stack| stack.child_by_name("failed").is_some())
        .unwrap_or_else(|| panic!("the page has no info bar"))
}

/// The state the info bar shows, if it is shown.
pub(super) fn info_shown(page: &Page) -> Option<String> {
    let stack = info_stack(page);
    let revealer = stack
        .parent()
        .and_downcast::<gtk::Revealer>()
        .unwrap_or_else(|| panic!("the info bar is not revealed by a revealer"));
    revealer.reveals_child().then(|| {
        stack
            .visible_child_name()
            .map_or_default(|name| name.to_string())
    })
}

/// The info bar in each of its states, each shown in a window by a page
/// of its own, raised, as a person meets it: a file whose reading was
/// denied, so that both its buttons are offered; characters its encoding
/// cannot read; a file changed on disk; a draft restored; changes of a
/// file restored. Its files lie in a folder of the home folder, so that
/// the header names their folder alike on every machine, and the folder
/// is removed when it ends; the file whose reading is denied is denied by
/// its own permissions, so that the folder can be removed however the test
/// ends. The session's history, which the files and drafts shown enter, is
/// cleared as it begins and as it ends: each document the history lists
/// makes every new window and document slower (roadmap M22.455; 46
/// languages of the states made a new document take 400 ms in place of
/// 7), so the states pay for no file the target's earlier tests opened,
/// and its later tests for none the states opened.
pub(super) struct InfoBars {
    /// The folder its files lie in.
    folder: PathBuf,
    /// Where its drafts are kept.
    drafts: PathBuf,
    /// The files changed on disk so far: each change is to a file of its own.
    changes: Cell<u32>,
}

impl InfoBars {
    /// The info bar's states, their files in `Notes` of the home folder.
    pub(super) fn new() -> Self {
        session().clear_history();
        let folder = glib::home_dir().join("Notes");
        std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        let secret = folder.join("secret.txt");
        std::fs::write(&secret, "secret\n").unwrap_or_else(|error| panic!("{}", said(&error)));
        set_mode(&secret, 0o000);
        // A UTF-8 mark, and past the block the encoding is guessed from a
        // byte that is no UTF-8: no other set is the file's, so its bytes
        // are shown as their codes.
        let mut mixed = b"\xef\xbb\xbf".to_vec();
        mixed.extend_from_slice(&b"plain words\n".repeat(2000));
        mixed.extend_from_slice(b"caf\xe9\n");
        std::fs::write(folder.join("mixed.txt"), &mixed)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(folder.join("kept.txt"), "on disk\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self {
            drafts: folder.join("drafts"),
            folder,
            changes: Cell::new(0),
        }
    }

    /// Opens `file` in `window` and waits until its info bar shows `state`.
    fn opening(window: &Window, file: &Path, state: &str) {
        let file = gio::File::for_path(file);
        windows().open(window, &file, None);
        until("the document opened", || {
            window.visible_page().is_some_and(|page| {
                page.document()
                    .file()
                    .is_some_and(|shown| shown.equal(&file))
            })
        });
        showing(window, state);
    }

    /// A file whose reading was denied: Retry.
    pub(super) fn failed(&self, window: &Window) {
        Self::opening(window, &self.folder.join("secret.txt"), "failed");
    }

    /// A file with characters its encoding cannot read: Change Encoding.
    pub(super) fn encoding(&self, window: &Window) {
        Self::opening(window, &self.folder.join("mixed.txt"), "encoding");
    }

    /// A file another program changed: Discard Changes and Reload.
    pub(super) fn changed(&self, window: &Window) {
        let change = self.changes.get() + 1;
        self.changes.set(change);
        let name = format!("watched-{change}.txt");
        opened(window, &self.folder, &name, b"before\n");
        // Another program's write, its time set apart from the time read.
        let mut changed = std::fs::File::create(self.folder.join(&name))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::io::Write::write_all(&mut changed, b"after\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        changed
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drop(changed);
        showing(window, "changed");
    }

    /// A draft restored without a file: Save As, and Close.
    pub(super) fn restored_draft(&self, window: &Window) {
        self.restored(window, None, "restored-draft");
    }

    /// Changes of a file restored: Discard, Save, and Close.
    pub(super) fn restored_file(&self, window: &Window) {
        self.restored(
            window,
            Some(&gio::File::for_path(self.folder.join("kept.txt"))),
            "restored-file",
        );
    }

    /// Restores in `window` a draft of `file`, or of none, and waits until
    /// its info bar shows `state`.
    fn restored(&self, window: &Window, file: Option<&gio::File>, state: &str) {
        let id = draft_of(&self.drafts, "draft text\n");
        let stamp = file
            .and_then(FileExt::path)
            .and_then(|path| crate::file_stamp(&path));
        let document = Document::restored(&self.drafts, &id, file, stamp);
        added(window, &document);
        loaded(&document);
        showing(window, state);
    }
}

/// Waits until the page `window` shows has read its document and its info
/// bar shows `state`.
fn showing(window: &Window, state: &str) {
    let page = page(window);
    until(&format!("the info bar's {state}"), || {
        !page.document().busy() && info_shown(&page).as_deref() == Some(state)
    });
}

impl Drop for InfoBars {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
        session().clear_history();
    }
}

/// The button of the info bar's shown state that activates `action`.
pub(super) fn info_button(page: &Page, action: &str) -> gtk::Button {
    let shown = info_stack(page)
        .visible_child()
        .unwrap_or_else(|| panic!("the info bar shows nothing"));
    of_type::<gtk::Button>(&shown)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some(action))
        .unwrap_or_else(|| panic!("the info bar's state has no button for {action}"))
}

/// Presses `button` as a person does.
pub(super) fn press_button(button: &gtk::Button) {
    button.emit_clicked();
    drained();
}

/// The alert shown over `window`.
pub(super) fn page_alert(window: &Window) -> adw::AlertDialog {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert shown"))
}

/// The language GtkSourceView names `id`.
fn source_language(id: &str) -> sourceview5::Language {
    sourceview5::LanguageManager::default()
        .language(id)
        .unwrap_or_else(|| panic!("GtkSourceView knows no {id}"))
}

/// Whether a document's language is GtkSourceView's `id`.
fn is_language(document: &Document, id: &str) -> bool {
    document
        .language()
        .is_some_and(|language| language.id() == id)
}

/// A file that cannot be read is said in the info bar with its reason and
/// a way to try again, its reading denied and allowed again later; a
/// person's typing and deleting do not change its text, which a program
/// may still set, while the view stays editable for input methods
/// (upstream's #454); it is not saved over the file; read again once it
/// can be, the person edits it again.
fn failed_load_is_said() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("later.txt");
    std::fs::write(&path, "readable now\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let withheld = Withheld::new(&path, 0o000);
    windows().open(&window, &gio::File::for_path(&path), None);
    until("the failure", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.had_error() && !document.busy()
        })
    });
    let page = page(&window);
    let document = page.document();
    assert_eq!(info_shown(&page).as_deref(), Some("failed"));
    let reason = document
        .failure()
        .map_or_default(|failure| failure.message().to_owned());
    assert_ne!(reason, "");
    let shown = info_stack(&page)
        .child_by_name("failed")
        .unwrap_or_else(|| panic!("no failed state"));
    assert!(
        of_type::<gtk::Label>(&shown)
            .iter()
            .any(|label| label.label() == reason),
        "the reason is not shown"
    );
    assert!(
        document
            .failure()
            .is_some_and(|failure| failure.matches(gio::IOErrorEnum::PermissionDenied))
    );
    let retry = info_button(&page, "page.retry");
    assert!(retry.is_visible(), "a denied read is not offered again");
    assert!(document.read_failed());
    let view = page.view();
    assert!(view.is_editable(), "the view was made uneditable");
    let mut end = document.end_iter();
    document.insert(&mut end, "set by the program");
    view.emit_insert_at_cursor("typed");
    view.emit_backspace();
    assert_eq!(
        text_of(&document),
        "set by the program",
        "a person edited a document not read whole"
    );
    document.set_text("");
    let saving = document.clone();
    let refused = completed("the refused save", async move { saving.save(None).await });
    assert!(
        refused.is_err_and(|error| error.matches(gio::IOErrorEnum::PartialInput)),
        "a document not read whole was saved over its file"
    );
    drop(withheld);
    // The text set here is the test's, not the person's: Retry reads only a
    // text with nothing of theirs to set aside, and is offered only while
    // its bar shows (the review's finding 4).
    document.set_modified(false);
    assert!(retry.is_sensitive(), "Retry not offered over a failed read");
    press_button(&retry);
    until("the file read", || {
        !document.had_error() && !document.busy() && text_of(&document) == "readable now"
    });
    assert!(
        !retry.is_sensitive(),
        "Retry offered over a file read whole"
    );
    view.emit_insert_at_cursor("typed ");
    assert_eq!(text_of(&document), "typed readable now");
    assert_eq!(info_shown(&page), None);
    document.set_modified(false);
    window.destroy();
}

/// A failure whose message holds a long path without a space wraps inside
/// the info bar: the window keeps its width, and asks for no more.
fn long_failure() {
    let scratch = scratch();
    let mut path = scratch.path().to_owned();
    for part in 0..3 {
        path.push(format!("{part}{}", "x".repeat(200)));
    }
    std::fs::create_dir_all(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    path.push("withheld.txt");
    std::fs::write(&path, "withheld\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let withheld = Withheld::new(&path, 0o000);
    let window = window();
    let width = window.width();
    windows().open(&window, &gio::File::for_path(&path), None);
    until("the failure", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.had_error() && !document.busy()
        })
    });
    let page = page(&window);
    assert_eq!(info_shown(&page).as_deref(), Some("failed"));
    let reason = page
        .document()
        .failure()
        .map_or_default(|failure| failure.message().to_owned());
    assert!(reason.contains(&"x".repeat(200)), "{reason}");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let (minimum, _, _, _) = page.measure(gtk::Orientation::Horizontal, -1);
    assert!(
        minimum <= width,
        "the page asks for {minimum} pixels, more than the window's {width}"
    );
    assert_eq!(window.width(), width);
    drop(withheld);
    window.destroy();
}

/// A file of bytes neither UTF-8 nor the legacy set of the person's
/// language reads -- Windows-1252 has no character at 0x81 (the WHATWG
/// encoding standard's index-windows-1252 maps it to the control U+0081,
/// which iconv refuses) -- is read in ISO 8859-1, the last resort, which
/// writes every byte back as it was, and said in the info bar, which names
/// the encoding read and opens the encoding dialog; its text stays a
/// person's to edit; read again in an encoding named, the bar goes.
fn fallback() {
    let scratch = scratch();
    let window = window();
    // Lines of 6,000 characters, within the line bound (R12.7).
    let mut contents = [b"ascii ".repeat(1000), b"\n".to_vec()].concat().repeat(4);
    contents.extend_from_slice(b"\ncaf\xe9 \x81\n");
    let path = scratch.path().join("mixed.txt");
    std::fs::write(&path, &contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    windows().open(&window, &gio::File::for_path(&path), None);
    until("the last resort", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.reading().map(|(step, _)| step)
                == Some(atomos_text_editor_model::encoding::Step::LastResort)
                && !document.busy()
        })
    });
    let page = page(&window);
    let document = page.document();
    assert!(!document.had_error());
    assert_eq!(info_shown(&page).as_deref(), Some("encoding"));
    assert!(text_of(&document).ends_with("\ncaf\u{e9} \u{81}"));
    assert_eq!(document.charset(), "ISO-8859-1");
    let shown = info_stack(&page)
        .child_by_name("encoding")
        .unwrap_or_else(|| panic!("no encoding state"));
    assert!(
        of_type::<gtk::Label>(&shown).iter().any(|label| label.label()
            == "No encoding of this file was found, so it was read as Western European (ISO-8859-1), which writes every byte back as it was. If letters look wrong, reopen it in its own encoding."),
        "the bar names not the encoding read"
    );
    assert!(!document.read_failed());
    assert!(
        !document.is_modified(),
        "a text read in the last resort was marked changed"
    );
    let before = document.char_count();
    page.view().emit_insert_at_cursor("typed ");
    assert_eq!(
        document.char_count(),
        before + 6,
        "a person could not edit a text read whole"
    );
    document.set_modified(false);
    press_button(&info_button(&page, "page.reopen-with-encoding"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("the encoding dialog is not shown"));
    dialog.close();
    drained();
    let reading = document.clone();
    completed("the reading in Latin-9", async move {
        reading
            .reload(consented(&reading), Some("ISO-8859-15"))
            .await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(text_of(&document).ends_with("\ncaf\u{e9} \u{81}"));
    assert_eq!(document.charset(), "ISO-8859-15");
    assert!(!document.had_error());
    assert_eq!(document.reading(), None, "a set chosen was said guessed");
    assert!(!document.is_modified());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// The consent to read `document` again, which has no changes.
pub(super) fn consented(document: &Document) -> Consent {
    Consent::unchanged(document).unwrap_or_else(|| panic!("the document has changes"))
}

/// Reads the document again in `charset`.
fn reread(document: &Document, charset: &'static str) -> Result<(), glib::Error> {
    let reading = document.clone();
    completed("the reading", async move {
        reading
            .reload(consented(&reading), Some(charset))
            .await
            .map(|_| ())
    })
}

/// A file read in an encoding named takes the line ends of its first
/// line, the last one kept apart where the buffer keeps it implicit; a
/// second reading begun while one runs is refused.
fn converted() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "ends.txt", b"one\r\ntwo\r\n");
    let document = page.document();
    let path = scratch.path().join("ends.txt");
    reread(&document, "UTF-8").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(document.newline_type(), sourceview5::NewlineType::CrLf);
    assert_eq!(text_of(&document), "one\r\ntwo");
    std::fs::write(&path, "a\rb\r").unwrap_or_else(|error| panic!("{}", said(&error)));
    reread(&document, "UTF-8").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(document.newline_type(), sourceview5::NewlineType::Cr);
    assert_eq!(text_of(&document), "a\rb");
    std::fs::write(&path, "single").unwrap_or_else(|error| panic!("{}", said(&error)));
    reread(&document, "UTF-8").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(document.newline_type(), sourceview5::NewlineType::Lf);
    assert_eq!(text_of(&document), "single");
    page.page_settings()
        .set_property("implicit-trailing-newline", false);
    assert!(!document.is_implicit_trailing_newline());
    std::fs::write(&path, "x\ny\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    reread(&document, "UTF-8").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(text_of(&document), "x\ny\n");
    assert_eq!(document.charset(), "UTF-8");
    let first = started({
        let document = document.clone();
        async move {
            document
                .reload(consented(&document), Some("UTF-8"))
                .await
                .map(|_| ())
        }
    });
    let second = started({
        let document = document.clone();
        async move {
            document
                .reload(consented(&document), Some("ISO-8859-1"))
                .await
                .map(|_| ())
        }
    });
    ended_slot("the first reading", &first).unwrap_or_else(|error| panic!("{}", said(&error)));
    // One read at a time: the second, begun while the first runs, is
    // refused, and the first read's encoding stands.
    assert!(
        ended_slot("the second reading", &second)
            .is_err_and(|error| error.matches(gio::IOErrorEnum::Busy)),
        "a second reading ran beside the first"
    );
    assert!(!document.busy(), "two readings left the document busy");
    assert!(!document.loading());
    assert_eq!(text_of(&document), "x\ny\n");
    assert_eq!(document.charset(), "UTF-8");
    window.destroy();
}

/// A reload in an encoding that is none, or that cannot read the file,
/// and one of a file gone are said; a draft has nothing to read again.
fn failed_reloads() {
    let scratch = scratch();
    let window = window();
    let draft = page(&window).document();
    draft.insert_at_cursor("kept");
    draft.set_modified(false);
    let reading = draft.clone();
    let loaded = completed("the draft's reload", async move {
        reading.reload(consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(loaded.size, 0);
    assert_eq!(text_of(&draft), "kept");
    let (page, _) = opened(&window, scratch.path(), "bytes.txt", b"caf\xe9\n");
    let document = page.document();
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    // The read again is consented to as the text's, which has nothing to
    // lose: the step typed stays on the undo stack.
    document.set_modified(false);
    let held = text_of(&document);
    assert!(reread(&document, "NO-SUCH-CHARSET").is_err());
    assert!(document.had_error());
    assert_eq!(info_shown(&page).as_deref(), Some("failed"));
    // The text held is not the file's: no undo changes it either.
    document.undo();
    assert_eq!(
        text_of(&document),
        held,
        "an undo changed a text whose read failed"
    );
    assert!(
        reread(&document, "UTF-8").is_err(),
        "UTF-8 read Windows-1252"
    );
    assert!(document.had_error());
    std::fs::remove_file(scratch.path().join("bytes.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let reading = document.clone();
    let gone = completed("the reload", async move {
        reading.reload(consented(&reading), None).await
    });
    assert!(gone.is_err_and(|error| error.matches(gio::IOErrorEnum::NotFound)));
    std::fs::write(scratch.path().join("bytes.txt"), "back\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let reading = document.clone();
    completed("the reload", async move {
        reading.reload(consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!document.had_error());
    assert_eq!(text_of(&document), "back");
    window.destroy();
}

/// Reads `document` again from its file, in the encoding found for it.
fn reloaded(document: &Document) {
    let reading = document.clone();
    completed("the reload", async move {
        reading.reload(consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Places `document`'s cursor at character `offset` of line `line`.
fn place_at(document: &Document, line: i32, offset: i32) {
    let iter = document
        .iter_at_line_offset(line, offset)
        .unwrap_or_else(|| panic!("no character {offset} on line {line}"));
    document.place_cursor(&iter);
}

/// The cursor stays at its line and character where the text read again
/// holds them, at its line's end where the line is shorter, and at the
/// end where the line is gone.
fn reload_cursor() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(
        &window,
        scratch.path(),
        "moving.txt",
        b"first line\nsecond line\nthird\n",
    );
    let document = page.document();
    let path = scratch.path().join("moving.txt");
    place_at(&document, 1, 3);
    reloaded(&document);
    let cursor = document.cursor();
    assert_eq!((cursor.line, cursor.column), (2, Some(4)));
    place_at(&document, 1, 9);
    std::fs::write(&path, "first line\nsecond\nthird\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    reloaded(&document);
    let cursor = document.cursor();
    assert_eq!((cursor.line, cursor.column), (2, Some(7)));
    place_at(&document, 1, 5);
    std::fs::write(&path, "first line\n\nthird\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    reloaded(&document);
    let cursor = document.cursor();
    assert_eq!((cursor.line, cursor.column), (2, Some(1)));
    place_at(&document, 2, 0);
    std::fs::write(&path, "only\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    reloaded(&document);
    let cursor = document.cursor();
    assert_eq!((cursor.line, cursor.column), (1, Some(5)));
    window.destroy();
}

/// A draft written by an earlier run, with the file it belongs to or not.
pub(super) fn draft_of(drafts: &Path, text: &str) -> String {
    let id = glib::uuid_string_random().to_string();
    super::seeded(drafts, &id, text.as_bytes());
    id
}

/// Reads `document`, as the session does when it restores it.
pub(super) fn loaded(document: &Document) {
    let reading = document.clone();
    completed("the load", async move {
        reading.load(consented(&reading), None).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A draft restored without a file is said, and the info bar is closed.
fn restored_draft() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let id = draft_of(&drafts, "kept words\n");
    let window = window();
    let document = Document::restored(&drafts, &id, None, None);
    let page = added(&window, &document);
    loaded(&document);
    assert!(document.was_restored());
    assert!(document.is_modified());
    assert!(document.is_draft());
    assert_eq!(text_of(&document), "kept words");
    assert_eq!(page.title(), "kept words");
    assert_eq!(info_shown(&page).as_deref(), Some("restored-draft"));
    press_button(&info_button(&page, "page.dismiss-info"));
    assert_eq!(info_shown(&page), None);
    document.set_modified(false);
    let gone = draft_of(&drafts, "of a file gone\n");
    let orphan = Document::restored(
        &drafts,
        &gone,
        Some(&gio::File::for_path(scratch.path().join("gone.txt"))),
        None,
    );
    loaded(&orphan);
    assert!(orphan.was_restored());
    assert!(!orphan.read_only());
    assert_eq!(text_of(&orphan), "of a file gone");
    orphan.set_modified(false);
    window.destroy();
}

/// Restored changes of a file are said; discarding them asks first, and
/// Cancel keeps them; Discard reads the file again and deletes the draft;
/// a document without changes is read again without asking.
fn restored_discarded() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let path = scratch.path().join("kept.txt");
    std::fs::write(&path, "on disk\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let id = draft_of(&drafts, "draft text\n");
    let window = window();
    let document = Document::restored(
        &drafts,
        &id,
        Some(&gio::File::for_path(&path)),
        crate::file_stamp(&path),
    );
    let page = added(&window, &document);
    loaded(&document);
    assert_eq!(info_shown(&page).as_deref(), Some("restored-file"));
    assert_eq!(text_of(&document), "draft text");
    assert!(document.is_modified());
    assert!(!document.read_only());
    press_button(&info_button(&page, "page.discard-changes"));
    let dialog = page_alert(&window);
    assert_eq!(
        dialog.heading().as_deref(),
        Some("Discard Changes to \u{201c}kept.txt\u{201d}?")
    );
    respond(&dialog, "_Cancel");
    assert_eq!(text_of(&document), "draft text");
    assert!(document.is_modified());
    press_button(&info_button(&page, "page.discard-changes"));
    respond(&page_alert(&window), "_Discard");
    until("the file read again", || {
        text_of(&document) == "on disk" && !document.is_modified() && !document.busy()
    });
    until("the draft deleted", || !draft_held(&drafts, &id));
    assert_eq!(info_shown(&page), None);
    completed("the discard without changes", {
        let page = page.clone();
        async move { page.discard_changes().await }
    });
    assert!(window.visible_dialog().is_none(), "asked without changes");
    assert_eq!(text_of(&document), "on disk");
    window.destroy();
}

/// Restored changes of a file are saved over it with the info bar's
/// button, and the draft is deleted.
fn restored_saved() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let path = scratch.path().join("kept.txt");
    std::fs::write(&path, "on disk\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let id = draft_of(&drafts, "draft text\n");
    let window = window();
    let document = Document::restored(
        &drafts,
        &id,
        Some(&gio::File::for_path(&path)),
        crate::file_stamp(&path),
    );
    let page = added(&window, &document);
    loaded(&document);
    press_button(&info_button(&page, "page.save"));
    until("the save", || {
        !document.is_modified()
            && !document.busy()
            && std::fs::read_to_string(&path).is_ok_and(|text| text == "draft text\n")
    });
    until("the draft deleted", || !draft_held(&drafts, &id));
    assert!(!document.needs_draft());
    assert_eq!(info_shown(&page), None);
    window.destroy();
}

/// A file its folder and its mode refuse to be written, once it is open,
/// is not written by anyone else -- not tried again as the administrator,
/// as upstream did --; the failure is said in an alert and in the journal
/// as a warning, and the text stays modified.
fn refused_save() {
    let scratch = scratch();
    let shut = scratch.path().join("shut");
    std::fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (page, file) = opened(&window, &shut, "fixed.txt", b"fixed\n");
    let document = page.document();
    document.insert_at_cursor("changed ");
    let file_mode = Withheld::new(&shut.join("fixed.txt"), 0o444);
    let folder_mode = Withheld::new(&shut, 0o555);
    let saving = page.clone();
    assert!(
        !completed("the save", async move { saving.save().await }),
        "a refused save was said to succeed"
    );
    let dialog = page_alert(&window);
    assert_eq!(dialog.heading().as_deref(), Some("Failed to save document"));
    assert!(!dialog.body().is_empty());
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_SAVED));
    assert_eq!(failure.priority, Priority::Warning);
    respond(&dialog, "_Close");
    assert!(window.visible_dialog().is_none());
    assert!(document.is_modified());
    assert!(document.file().is_some_and(|shown| shown.equal(&file)));
    drop(folder_mode);
    drop(file_mode);
    assert_eq!(
        std::fs::read_to_string(shut.join("fixed.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "fixed\n"
    );
    document.set_modified(false);
    window.destroy();
}

/// A draft without a file is not saved without one; a page busy saving
/// starts no second save, nor a save as; the save before closing, which
/// the person asked for, waits for the save that runs and then saves.
fn unsaved_restored() {
    let scratch = scratch();
    let window = window();
    let draft = page(&window).document();
    draft.insert_at_cursor("nowhere");
    let saving = draft.clone();
    let nowhere = completed("the save", async move { saving.save(None).await });
    assert!(nowhere.is_err_and(|error| error.matches(gio::IOErrorEnum::InvalidFilename)));
    draft.set_modified(false);
    let (page, _) = opened(&window, scratch.path(), "busy.txt", b"busy\n");
    page.document().insert_at_cursor("more ");
    let first = started({
        let page = page.clone();
        async move { page.save().await }
    });
    let second = started({
        let page = page.clone();
        async move { page.save().await }
    });
    let third = saving_as(&page);
    let closing = started({
        let page = page.clone();
        async move { page.save_on_closing().await }
    });
    assert!(ended_slot("the first save", &first));
    assert!(
        !ended_slot("the second save", &second),
        "a busy page saved again"
    );
    assert!(!ended_slot("the save as", &third), "a busy page saved as");
    assert!(
        ended_slot("the save before closing", &closing),
        "the save before closing was dropped while the page was busy"
    );
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// Text typed while the file is written may be missing from it: the
/// document stays modified and its draft due, the draft not deleted. The
/// save names the file, so that it asks nothing before it writes and the
/// typing falls in the write (text typed while a save that names no file
/// asks it is written, see `overwrite::typed_while_asked`).
fn typed_during_save() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "typed.txt", b"before\n");
    let document = page.document();
    document.insert_at_cursor("saved ");
    let own = gio::File::for_path(scratch.path().join("typed.txt"));
    let saving = started({
        let document = document.clone();
        async move { document.save(Some(&own)).await }
    });
    let typing = started({
        let document = document.clone();
        async move { document.insert_at_cursor("late ") }
    });
    ended_slot("the save", &saving).unwrap_or_else(|error| panic!("{}", said(&error)));
    ended_slot("the typing", &typing);
    assert!(
        document.is_modified(),
        "text typed during the save is marked saved"
    );
    assert!(
        document.needs_draft(),
        "text typed during the save is not due a draft"
    );
    let typed = std::fs::read_to_string(scratch.path().join("typed.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(typed.starts_with("saved "), "{typed}");
    document.set_modified(false);
    window.destroy();
}

/// A save as answered while the page is being read -- begun while the
/// dialog was open -- waits for the read to end, the encoding chosen not
/// set before, and then saves in it: nothing refused, nothing said.
fn save_as_waits() {
    let scratch = scratch();
    let settings = fresh_settings();
    settings
        .set_string(
            setting::LAST_SAVE_DIRECTORY,
            &gio::File::for_path(scratch.path()).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("caf\u{e9}");
    let saving = saving_as(&page);
    let chooser = file_chooser(&window);
    choose_in_dialog(&chooser, "Western (ISO-8859-15)");
    let writer = half_read(&document);
    // The answer, once taken, writes the folder saved in: cleared, it says
    // when the save as has the answer.
    settings
        .set_string(setting::LAST_SAVE_DIRECTORY, "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    press(&chooser, "_Save");
    until("the answer taken", || {
        !settings.string(setting::LAST_SAVE_DIRECTORY).is_empty()
    });
    drained();
    assert!(saving.borrow().is_none(), "the save as did not wait");
    assert_eq!(
        document.charset(),
        "UTF-8",
        "the encoding was set while the page was read"
    );
    assert!(window.visible_dialog().is_none(), "a refusal was said");
    drop(writer);
    assert!(ended_slot("the save as", &saving), "the save as failed");
    assert_eq!(document.charset(), "ISO-8859-15");
    assert!(
        document
            .file()
            .and_then(|file| file.path())
            .is_some_and(|path| path.exists()),
        "nothing was written"
    );
    assert!(!document.is_modified());
    window.destroy();
    fresh_settings();
}

/// Requirement: M22.706: Save As and the save before closing ask first,
/// as Save does, where the encoding cannot hold every character: Cancel
/// writes nothing, and Save As keeps the encoding the text had. Technique:
/// equivalence partitioning of the saves that ask. Oracle: the folder's
/// files; ISO 8859-15 holds Latin letters alone (ISO/IEC 8859-15's
/// repertoire), no CJK ideograph.
fn unencodable_asked_by_every_save() {
    let scratch = scratch();
    fresh_settings()
        .set_string(
            setting::LAST_SAVE_DIRECTORY,
            &gio::File::for_path(scratch.path()).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    windows().new_draft(&window);
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("\u{4e2d}");
    let asked = || {
        until("the question", || {
            window
                .visible_dialog()
                .is_some_and(|dialog| dialog.is::<adw::AlertDialog>())
        });
        page_alert(&window)
    };
    let saving = saving_as(&page);
    let chooser = file_chooser(&window);
    choose_in_dialog(&chooser, "Western (ISO-8859-15)");
    press(&chooser, "_Save");
    respond(&asked(), "_Cancel");
    assert!(!ended_slot("the save as", &saving));
    assert_eq!(document.charset(), "UTF-8", "the encoding chosen was kept");
    document.set_charset("ISO-8859-15".to_owned());
    let closing = started({
        let page = page.clone();
        async move { page.save_on_closing().await }
    });
    respond(&asked(), "_Cancel");
    assert!(!ended_slot("the save before closing", &closing));
    let written = std::fs::read_dir(scratch.path())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .count();
    assert_eq!(written, 0, "a save the person cancelled wrote");
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// Starts a save as of `page`.
pub(super) fn saving_as(page: &Page) -> Slot<bool> {
    let page = page.clone();
    started(async move { page.save_as().await })
}

/// GTK's file chooser over `window`, which the file dialog shows without
/// a portal, once it shows its first folder: a chooser to save always
/// begins in one, and its Save reads the name against it (the test kit's
/// `chooser`).
pub(super) fn file_chooser(window: &Window) -> gtk::Window {
    let shown = Chooser::over(window);
    shown.begun();
    shown.window().clone()
}

/// Chooses `label` in the drop-down of the file chooser that offers it.
fn choose_in_dialog(chooser: &gtk::Window, label: &str) {
    let chosen = of_type::<gtk::DropDown>(chooser)
        .into_iter()
        .any(|drop_down| {
            let Some(list) = drop_down.model().and_downcast::<gtk::StringList>() else {
                return false;
            };
            let found =
                (0..list.n_items()).find(|index| list.string(*index).as_deref() == Some(label));
            if let Some(index) = found {
                drop_down.set_selected(index);
            }
            found.is_some()
        });
    assert!(chosen, "the file chooser offers no {label}");
}

/// Presses the button of `root` labelled `label`.
pub(super) fn press(root: &impl IsA<gtk::Widget>, label: &str) {
    press_button(
        &of_type::<gtk::Button>(root)
            .into_iter()
            .find(|button| button.label().as_deref() == Some(label))
            .unwrap_or_else(|| panic!("no button {label}")),
    );
}

/// A save as: the text, the line ends and the encoding chosen in the
/// dialog where any is, the bytes written, and the character set kept.
type SaveAs = (
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static [u8],
    &'static str,
);

/// The saves as the test makes.
const SAVES_AS: [SaveAs; 4] = [
    (
        "Windows\ncaf\u{e9}",
        Some("Windows"),
        Some("Western (ISO-8859-15)"),
        b"Windows\r\ncaf\xe9\r\n",
        "ISO-8859-15",
    ),
    (
        "Mac\ncaf\u{e9}",
        Some("Mac OS Classic"),
        None,
        b"Mac\rcaf\xc3\xa9\r",
        "UTF-8",
    ),
    (
        "Unix\ncaf\u{e9}",
        Some("Unix/Linux"),
        None,
        b"Unix\ncaf\xc3\xa9\n",
        "UTF-8",
    ),
    (
        "Unchanged\ncaf\u{e9}",
        None,
        None,
        b"Unchanged\ncaf\xc3\xa9\n",
        "UTF-8",
    ),
];

/// Save As writes a draft into the folder last saved in, under the name
/// its first words suggest, with the line ends and the encoding chosen in
/// the dialog, and remembers the folder; cancelled, it writes nothing; a
/// file's dialog opens in its folder.
fn save_as() {
    let scratch = scratch();
    let folder = gio::File::for_path(scratch.path()).uri().to_string();
    let settings = fresh_settings();
    let elsewhere = scratch.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_string(
            setting::LAST_SAVE_DIRECTORY,
            &gio::File::for_path(&elsewhere).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    for (index, (text, line_ends, encoding, written, charset)) in SAVES_AS.into_iter().enumerate() {
        windows().new_draft(&window);
        let page = page(&window);
        let document = page.document();
        document.insert_at_cursor(text);
        let name = format!("{}.txt", page.title());
        let saving = saving_as(&page);
        let chooser = file_chooser(&window);
        if let Some(line_ends) = line_ends {
            choose_in_dialog(&chooser, line_ends);
        }
        if let Some(encoding) = encoding {
            choose_in_dialog(&chooser, encoding);
        }
        if index == 0 {
            // The first saves into the folder last saved in; it is moved
            // to the scratch directory, which later saves start in.
            press(&chooser, "_Cancel");
            assert!(!ended_slot("the cancelled save", &saving));
            settings
                .set_string(setting::LAST_SAVE_DIRECTORY, &folder)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            let again = saving_as(&page);
            let chooser = file_chooser(&window);
            choose_in_dialog(&chooser, "Windows");
            choose_in_dialog(&chooser, "Western (ISO-8859-15)");
            press(&chooser, "_Save");
            assert!(ended_slot("the save as", &again));
        } else {
            press(&chooser, "_Save");
            assert!(ended_slot("the save as", &saving));
        }
        let path = scratch.path().join(&name);
        assert_eq!(
            std::fs::read(&path).unwrap_or_else(|error| panic!("{name}: {}", said(&error))),
            written,
            "{name}"
        );
        assert_eq!(document.charset(), charset);
        assert!(!document.is_modified());
        assert_eq!(page.title(), name);
        assert_eq!(settings.string(setting::LAST_SAVE_DIRECTORY), folder);
    }
    assert_eq!(
        std::fs::read_dir(&elsewhere)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .count(),
        0,
        "the cancelled save wrote"
    );
    let page = page(&window);
    let before = page.document().file();
    let saving = saving_as(&page);
    press(&file_chooser(&window), "_Cancel");
    assert!(!ended_slot("the cancelled save", &saving));
    assert_eq!(page.document().file(), before);
    window.destroy();
    fresh_settings();
}

/// A save as answered with the root folder, which lies in no folder,
/// keeps the folder last saved in, fails, and says so; the document stays
/// a modified draft. GTK's chooser answers a typed folder whatever it is
/// once its accepting is asked through its action, as a portal's may.
fn saved_as_root() {
    let scratch = scratch();
    let folder = gio::File::for_path(scratch.path()).uri().to_string();
    let window = window();
    let settings = fresh_settings();
    settings
        .set_string(setting::LAST_SAVE_DIRECTORY, &folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("rootless");
    let saving = saving_as(&page);
    let chooser = file_chooser(&window);
    let location = descendants(chooser.upcast_ref())
        .into_iter()
        .find(|widget| widget.type_().name() == "GtkFileChooserEntry")
        .and_downcast::<gtk::Editable>()
        .unwrap_or_else(|| panic!("the file chooser has no location entry"));
    location.set_text("/");
    assert!(location.grab_focus(), "the location entry took no focus");
    activate(&chooser, "response.activate");
    assert!(
        !ended_slot("the save as", &saving),
        "a save to the root folder was said to succeed"
    );
    let dialog = page_alert(&window);
    assert_eq!(dialog.heading().as_deref(), Some("Failed to save document"));
    assert!(!dialog.body().is_empty());
    respond(&dialog, "_Close");
    assert!(window.visible_dialog().is_none());
    assert_eq!(
        settings.string(setting::LAST_SAVE_DIRECTORY),
        folder,
        "the folder last saved in was changed"
    );
    assert!(document.is_modified());
    assert!(document.is_draft());
    assert!(document.file().is_none());
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// A file named that is not there yet opens empty, writable and saved; a
/// draft without a draft written reads nothing.
fn missing() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let window = window();
    let document = Document::for_file(
        &drafts,
        &gio::File::for_path(scratch.path().join("not-yet.txt")),
    );
    let page = added(&window, &document);
    loaded(&document);
    assert_eq!(document.char_count(), 0);
    assert!(!document.is_modified());
    assert!(!document.read_only());
    assert!(!document.had_error());
    assert_eq!(page.title(), "not-yet.txt");
    let saving = document.clone();
    completed(
        "the save of nothing",
        async move { saving.save(None).await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("not-yet.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "",
        "an empty document is saved with a line end"
    );
    assert!((document.busy_progress() - 1.0).abs() < f64::EPSILON);
    let draft = Document::new(&drafts);
    loaded(&draft);
    assert_eq!(draft.char_count(), 0);
    assert!(!draft.is_modified());
    window.destroy();
}

/// Reads `document` with the language the session remembers for it.
fn loaded_as(document: &Document, syntax: Language) {
    let reading = document.clone();
    completed("the load", async move {
        reading.load(consented(&reading), Some(&syntax)).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The language a person chose before is restored: plain text and a
/// language GtkSourceView knows as choices; one it does not know is
/// guessed again.
fn syntax_restored() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    for name in ["plain.rs", "named.txt", "unknown.rs"] {
        std::fs::write(scratch.path().join(name), "fn main() {}\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let file = |name: &str| gio::File::for_path(scratch.path().join(name));
    let plain = Document::for_file(&drafts, &file("plain.rs"));
    loaded_as(&plain, Language::Plain);
    assert!(plain.language().is_none());
    assert_eq!(plain.language_choice(), Some(Language::Plain));
    assert!(!plain.is_highlight_syntax());
    let rust: atomos_text_editor_model::session::LanguageId = "rust"
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let named = Document::for_file(&drafts, &file("named.txt"));
    loaded_as(&named, Language::Id(rust.clone()));
    assert!(is_language(&named, "rust"));
    assert_eq!(named.language_choice(), Some(Language::Id(rust)));
    assert!(named.is_highlight_syntax());
    let unknown_id: atomos_text_editor_model::session::LanguageId = "no-such-language"
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let unknown = Document::for_file(&drafts, &file("unknown.rs"));
    loaded_as(&unknown, Language::Id(unknown_id));
    assert!(
        is_language(&unknown, "rust"),
        "the name was not guessed from"
    );
    assert_eq!(unknown.language_choice(), None);
}

/// A language spec whose identifier is longer than the session keeps.
const LONG_LANGUAGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<language id="ID" name="Long Fixture" version="2.0" section="Other">
  <metadata>
    <property name="globs">*.longfixture</property>
  </metadata>
  <definitions>
    <context id="ID">
      <include>
        <context id="word">
          <keyword>fixture</keyword>
        </context>
      </include>
    </context>
  </definitions>
</language>
"#;

/// A language spec whose metadata suggests a suffix other than its glob's,
/// and, where `NAME` is replaced by a property, a whole name.
const SUGGESTING_LANGUAGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<language id="ID" name="Suggesting Fixture" version="2.0" section="Other">
  <metadata>
    <property name="globs">*.globbed</property>
    <property name="suggested-suffix">.suggested</property>
    NAME
  </metadata>
  <definitions>
    <context id="ID">
      <include>
        <context id="word">
          <keyword>fixture</keyword>
        </context>
      </include>
    </context>
  </definitions>
</language>
"#;

/// The languages of [`SUGGESTING_LANGUAGE`] under `directory`, with their
/// manager, which outlives their use: one that suggests a suffix, and one
/// that suggests a whole name too.
fn suggesting_languages(
    directory: &Path,
) -> (
    sourceview5::LanguageManager,
    sourceview5::Language,
    sourceview5::Language,
) {
    std::fs::create_dir(directory).unwrap_or_else(|error| panic!("{}", said(&error)));
    for (id, name) in [
        ("atomos-suffixed", ""),
        (
            "atomos-named",
            r#"<property name="suggested-name">Fixturefile</property>"#,
        ),
    ] {
        std::fs::write(
            directory.join(format!("{id}.lang")),
            SUGGESTING_LANGUAGE
                .replace("\"ID\"", &format!("\"{id}\""))
                .replace("NAME", name),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let manager = sourceview5::LanguageManager::new();
    manager.set_search_path(&[directory.to_string_lossy().as_ref()]);
    let language = |id: &str| {
        manager
            .language(id)
            .unwrap_or_else(|| panic!("the fixture {id} is not read"))
    };
    let (suffixed, named) = (language("atomos-suffixed"), language("atomos-named"));
    (manager, suffixed, named)
}

/// A language chosen names the page, gives the suggested name the suffix
/// its metadata suggests, not its glob's, or the whole name it suggests
/// (upstream's `_editor_document_suggest_filename`); it is remembered and
/// not guessed over, even when the first line ends; one whose identifier
/// the session cannot keep is not remembered; plain text suggests `.txt`; a
/// save keeps the language chosen.
fn language_chosen_names_page() {
    let scratch = scratch();
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("Fixture notes");
    let rust = source_language("rust");
    document.choose_language(Some(&rust));
    assert_eq!(page.language_name(), rust.name().as_str());
    assert_eq!(document.suggested_name(), "Fixture notes.rs");
    assert!(matches!(
        document.language_choice(),
        Some(Language::Id(id)) if id.as_str() == "rust"
    ));
    document.guess_language_again();
    assert!(is_language(&document, "rust"));
    let start = document.start_iter();
    document.place_cursor(&start);
    document.insert_at_cursor("#!/bin/sh\n");
    assert!(
        is_language(&document, "rust"),
        "a chosen language was guessed over"
    );
    let (_suggesting, suffixed, named) = suggesting_languages(&scratch.path().join("suggesting"));
    document.choose_language(Some(&suffixed));
    assert_eq!(
        document.suggested_name(),
        format!("{}.suggested", document.title())
    );
    document.choose_language(Some(&named));
    assert_eq!(document.suggested_name(), "Fixturefile");
    let identifier = format!("atomos-{}", "x".repeat(130));
    let languages = scratch.path().join("languages");
    std::fs::create_dir(&languages).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        languages.join("long.lang"),
        LONG_LANGUAGE.replace("\"ID\"", &format!("\"{identifier}\"")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let manager = sourceview5::LanguageManager::new();
    manager.set_search_path(&[languages.to_string_lossy().as_ref()]);
    let long = manager
        .language(&identifier)
        .unwrap_or_else(|| panic!("the long fixture is not read"));
    document.choose_language(Some(&long));
    assert_eq!(document.language_choice(), None);
    document.choose_language(None);
    assert_eq!(page.language_name(), "Plain Text");
    assert_eq!(page.property::<String>("language-name"), "Plain Text");
    assert_eq!(
        document.suggested_name(),
        format!("{}.txt", document.title())
    );
    document.set_modified(false);
    let (kept, _) = opened(&window, scratch.path(), "kept.txt", b"kept\n");
    kept.document().choose_language(Some(&rust));
    kept.document().insert_at_cursor("more ");
    let saving = kept.clone();
    assert!(completed("the save", async move { saving.save().await }));
    assert!(
        is_language(&kept.document(), "rust"),
        "the save guessed over the choice"
    );
    window.destroy();
}

/// A language chosen in the dialog of a page outside any session is the
/// document's, with no session to remember it.
fn language_without_session() {
    let scratch = scratch();
    let document = Document::new(scratch.path());
    let page = Page::new(&document, &fresh_settings());
    let holder = gtk::Window::new();
    holder.set_child(Some(&page));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    activate(&page, "page.change-language");
    let dialog = gtk::Window::list_toplevels()
        .into_iter()
        .flat_map(|toplevel| of_type::<LanguageDialog>(&toplevel))
        .next()
        .unwrap_or_else(|| panic!("no language dialog"));
    let rust = of_type::<LanguageRow>(&dialog)
        .into_iter()
        .find(|row| {
            row.language()
                .is_some_and(|language| language.id() == "rust")
        })
        .unwrap_or_else(|| panic!("the dialog offers no Rust"));
    rust.parent()
        .and_downcast::<gtk::ListBox>()
        .unwrap_or_else(|| panic!("a row outside a list"))
        .emit_by_name::<()>("row-activated", &[&rust]);
    drained();
    assert!(is_language(&document, "rust"));
    assert!(matches!(
        document.language_choice(),
        Some(Language::Id(id)) if id.as_str() == "rust"
    ));
    dialog.close();
    drained();
    holder.destroy();
}

/// A draft is titled by its first words, "New Document" without any; a
/// file by its name, or its address where it has none; the folder is
/// written home-relative, or as an address where no local path names it.
fn titles() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let draft = Document::new(&drafts);
    assert_eq!(draft.title(), "New Document");
    assert_eq!(page::subtitle(&draft), "Draft");
    assert_eq!(page::language_name(&draft), "Plain Text");
    draft.insert_at_cursor("  Shopping, list!  ");
    assert_eq!(draft.title(), "Shopping list");
    assert_eq!(draft.suggested_name(), "Shopping list.txt");
    let home = glib::home_dir();
    let local = Document::for_file(&drafts, &gio::File::for_path(home.join("docs/notes.txt")));
    assert_eq!(local.title(), "notes.txt");
    assert_eq!(page::subtitle(&local), "~/docs");
    let remote = Document::for_file(
        &drafts,
        &gio::File::for_uri("sftp://example.org/my%20dir/notes.txt"),
    );
    assert_eq!(remote.title(), "notes.txt");
    assert_eq!(page::subtitle(&remote), "sftp://example.org/my dir");
    let nameless = gio::File::for_uri("sftp://example.org/%zz");
    let unnamed = Document::for_file(&drafts, &nameless);
    assert_eq!(unnamed.title(), nameless.uri().as_str());
}

/// The go-to-line entry of a page.
fn go_to_line_entry(page: &Page) -> gtk::Entry {
    of_type::<gtk::Entry>(page)
        .into_iter()
        .find(|entry| entry.input_purpose() == gtk::InputPurpose::Digits)
        .unwrap_or_else(|| panic!("the page has no go-to-line entry"))
}

/// The cursor's line and character column, from one.
pub(super) fn cursor_of(document: &Document) -> (u32, Option<u32>) {
    let cursor = document.cursor();
    (cursor.line, cursor.column)
}

/// A column is counted on screen, tabs at the page's width, as the
/// position label counts it: one within a tab is the tab's start, one past
/// the line its end; a line alone goes to its first character that is not
/// a space, or to the end of a last line of spaces; a line past the text
/// and the end go to the end. The go-to-line entry takes digits and a
/// colon only, and Go with nothing in it moves nothing.
fn visual_column() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    page.page_settings().set_property("tab-width", 4_u32);
    assert_eq!(document.tab_width(), 4);
    document.set_text("\tab\tc\n  indented\n   ");
    document.place_cursor_at(at(1, Some(5)));
    assert_eq!(cursor_of(&document), (1, Some(2)));
    assert_eq!(page.position(), "Ln 1, Col 5");
    document.place_cursor_at(at(1, Some(3)));
    assert_eq!(cursor_of(&document), (1, Some(1)));
    document.place_cursor_at(at(1, Some(9)));
    assert_eq!(cursor_of(&document), (1, Some(5)));
    assert_eq!(page.position(), "Ln 1, Col 9");
    document.place_cursor_at(at(1, Some(99)));
    assert_eq!(cursor_of(&document), (1, Some(6)));
    document.place_cursor_at(at(2, None));
    assert_eq!(cursor_of(&document), (2, Some(3)));
    document.place_cursor_at(at(3, None));
    assert_eq!(cursor_of(&document), (3, Some(4)));
    document.place_cursor_at(at(3, Some(9)));
    assert_eq!(cursor_of(&document), (3, Some(4)));
    document.place_cursor_at(at(9, Some(2)));
    assert_eq!(cursor_of(&document), (3, Some(4)));
    document.place_cursor_at(at(1, None));
    assert_eq!(cursor_of(&document), (1, Some(2)), "a tab is a space");
    document.place_cursor_at(Target::End);
    assert_eq!(cursor_of(&document), (3, Some(4)));
    activate(&page, "page.show-goto-line");
    let entry = go_to_line_entry(&page);
    assert_eq!(entry.text(), "3");
    entry.set_text("");
    let mut position = 0;
    entry.insert_text("1a", &mut position);
    assert_eq!(
        entry.text(),
        "",
        "a letter was typed into the go-to-line entry"
    );
    entry.insert_text("1:5", &mut position);
    assert_eq!(entry.text(), "1:5");
    activate(&page, "page.goto-line");
    assert_eq!(cursor_of(&document), (1, Some(2)));
    assert_eq!(page.position(), "Ln 1, Col 5");
    activate(&page, "page.show-goto-line");
    entry.set_text("");
    activate(&page, "page.goto-line");
    assert_eq!(cursor_of(&document), (1, Some(2)));
    activate(&page, "search.hide");
    document.set_modified(false);
    window.destroy();
}

/// Standard input of bytes no encoding reads is read with GtkSourceView's
/// escapes in their place, and the failure said; the text is kept as
/// unsaved, so that nothing read is lost.
fn unreadable_stream() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(&[0; 4]));
    let reading = document.clone();
    let read = completed("standard input", async move {
        reading.load_stream(stream.upcast_ref()).await
    });
    assert!(
        read.is_err_and(|error| error.matches(sourceview5::FileLoaderError::ConversionFallback)),
        "bytes of no encoding were read"
    );
    assert_eq!(text_of(&document), "\\00\\00\\00\\00");
    assert!(document.is_modified());
    assert!(!document.busy());
    document.set_modified(false);
    window.destroy();
}

/// Writes `document`'s draft.
fn drafted(document: &Document) -> Result<(), glib::Error> {
    let writing = document.clone();
    completed("the draft", async move { writing.write_draft().await })
}

/// The draft is written with the document's line ends, into a directory
/// of its owner's alone, in a store open to others too; one asked for
/// while one is written waits for it, which writes the text changed
/// meanwhile before either answers; an empty draft is none; one that
/// cannot be ended is left, and none is written over what is in its place.
fn drafts_written() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let document = Document::new(&drafts);
    let draft = draft_at(&drafts, &document.draft_id());
    let discarded = Rc::new(Cell::new(0));
    let counted = discarded.clone();
    document.connect_local("draft-discarded", false, move |_| {
        counted.set(counted.get() + 1);
        None
    });
    drafted(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!draft.exists(), "an empty draft was written");
    assert_eq!(discarded.get(), 1);
    document.set_text("one\ntwo");
    assert!(document.needs_draft());
    document.set_newline_type(sourceview5::NewlineType::CrLf);
    drafted(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!document.needs_draft());
    assert_eq!(draft.text().as_deref(), Some(b"one\r\ntwo\r\n".as_slice()));
    let mode = std::fs::metadata(drafts.join(document.draft_id()))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o700,
        "the draft's directory is open: {mode:o}"
    );
    document.set_newline_type(sourceview5::NewlineType::Cr);
    let first = started({
        let document = document.clone();
        async move { document.write_draft().await }
    });
    let typed = started({
        let document = document.clone();
        async move {
            let end = document.end_iter();
            document.place_cursor(&end);
            document.insert_at_cursor("\nthree");
        }
    });
    let second = started({
        let document = document.clone();
        async move { document.write_draft().await }
    });
    ended_slot("the second draft", &second).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        draft.text().as_deref(),
        Some(b"one\rtwo\rthree\r".as_slice()),
        "the waiting write answered before the text was written"
    );
    ended_slot("the typing", &typed);
    ended_slot("the first draft", &first).unwrap_or_else(|error| panic!("{}", said(&error)));
    document.set_implicit_trailing_newline(false);
    document.set_newline_type(sourceview5::NewlineType::Lf);
    document.set_text("a\n\nb");
    drafted(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(draft.text().as_deref(), Some(b"a\n\nb".as_slice()));
    // A store that cannot take the draft away: the draft is left.
    let shut = Withheld::new(&drafts, 0o500);
    document.discard_draft(Ending::Superseded(document.newer()));
    until("the discard", || discarded.get() == 2);
    ran_for(PAUSE);
    drop(shut);
    assert!(draft.exists(), "a draft not ended is gone");
    // A folder in its index's place: no version is written over it.
    let index = drafts.join(document.draft_id()).join(atomos_drafts::INDEX);
    std::fs::remove_file(&index).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(&index).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        drafted(&document).is_err(),
        "a draft was written over a directory in its place"
    );
    document.set_modified(false);
}

/// A draft that cannot be written is said, to a write that waited for it
/// as well, and kept as the document's draft failure.
fn draft_unwritten() {
    let scratch = scratch();
    let blocked = scratch.path().join("a-file");
    std::fs::write(&blocked, "").unwrap_or_else(|error| panic!("{}", said(&error)));
    let homeless = Document::new(&blocked.join("drafts"));
    homeless.set_text("homeless");
    let running = started({
        let homeless = homeless.clone();
        async move { homeless.write_draft().await }
    });
    let later = started({
        let homeless = homeless.clone();
        async move { homeless.write_draft().await }
    });
    for failed in [
        ended_slot("the write", &running),
        ended_slot("the later write", &later),
    ] {
        // Its folder's place is a file: GIO's code for it, which the
        // journal says, kept (REQ-SEC-250).
        assert!(
            failed.is_err_and(|error| {
                error.matches(gio::IOErrorEnum::NotDirectory) && !error.message().is_empty()
            }),
            "a draft in no directory was written, or said without GIO's code for it"
        );
    }
    assert!(homeless.draft_failed());
    homeless.set_modified(false);
}

/// A draft discarded while it is written -- the document saved, read again
/// or its changes discarded meanwhile -- does not come back once written,
/// nor is its writing told; the next write writes it again.
fn discarded_while_written() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let document = Document::new(&drafts);
    let draft = draft_at(&drafts, &document.draft_id());
    let written = Rc::new(Cell::new(0));
    let told = written.clone();
    document.connect_local("draft-written", false, move |_| {
        told.set(told.get() + 1);
        None
    });
    document.set_text("discarded");
    let writing = started({
        let document = document.clone();
        async move { document.write_draft().await }
    });
    let discarding = started({
        let document = document.clone();
        async move { document.discard_draft(Ending::Superseded(document.newer())) }
    });
    ended_slot("the discard", &discarding);
    ended_slot("the write", &writing).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the draft deleted", || !draft.exists());
    ran_for(PAUSE);
    assert!(!draft.exists(), "a draft discarded while written came back");
    assert_eq!(written.get(), 0, "a discarded draft was told written");
    drafted(&document).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(draft.exists());
    assert_eq!(written.get(), 1);
    // The person agreeing to lose its changes while it is written: the
    // draft is ended so as well once written, and gone.
    document.set_text("lost");
    let writing = started({
        let document = document.clone();
        async move { document.write_draft().await }
    });
    let discarding = started({
        let document = document.clone();
        async move { document.discard_draft(Ending::Confirmed(Confirmation::given())) }
    });
    ended_slot("the confirmed discard", &discarding);
    ended_slot("the write", &writing).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the draft deleted", || !draft.exists());
    ran_for(PAUSE);
    assert!(!draft.exists(), "a draft lost while written came back");
    assert_eq!(written.get(), 1, "a lost draft was told written");
    document.set_modified(false);
}

/// A file among the libraries' resources GtkSourceView reads its
/// languages from.
fn resource_file() -> gio::File {
    for directory in sourceview5::LanguageManager::default().search_path() {
        let Some(path) = directory.strip_prefix("resource://") else {
            continue;
        };
        let Ok(names) = gio::resources_enumerate_children(path, gio::ResourceLookupFlags::NONE)
        else {
            continue;
        };
        if let Some(name) = names.iter().find(|name| name.ends_with(".lang")) {
            return gio::File::for_uri(&format!("{}/{name}", directory.trim_end_matches('/')));
        }
    }
    panic!("GtkSourceView reads no language from its resources")
}

/// A document of a resource, which no local path names, is read, its
/// folder written as its address, and said read-only: GIO says no one
/// writes a resource.
fn resource() {
    let scratch = scratch();
    let window = window();
    let file = resource_file();
    let document = Document::for_file(&scratch.path().join("drafts"), &file);
    let page = added(&window, &document);
    loaded(&document);
    assert!(text_of(&document).contains("<language"));
    assert!(!document.had_error());
    assert!(document.read_only());
    assert!(
        page.subtitle().starts_with("resource:///"),
        "{}",
        page.subtitle()
    );
    window.destroy();
}

/// The search bar's revealer of a page.
fn search_revealer(page: &Page) -> gtk::Revealer {
    of_type::<gtk::Revealer>(page)
        .into_iter()
        .find(|revealer| {
            revealer
                .child()
                .is_some_and(|child| child.is::<adw::Clamp>())
        })
        .unwrap_or_else(|| panic!("the page has no search bar"))
}

/// The page copies its whole text, zooms in, out and back, shows the
/// search bar for the next match where it is hidden and for replacing, and
/// names its language.
fn page_actions() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_text("copied\ntext");
    activate(&page, "page.copy-all");
    let clipboard = page.clipboard();
    let copied = completed("the clipboard", async move {
        clipboard.read_text_future().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(copied.as_deref(), Some("copied\ntext"));
    let view = page.view();
    activate(&page, "page.zoom-in");
    activate(&page, "page.zoom-in");
    assert_eq!(view.font_scale(), 2);
    activate(&page, "page.zoom-out");
    assert_eq!(view.font_scale(), 1);
    activate(&page, "page.zoom-one");
    assert_eq!(view.font_scale(), 0);
    let revealer = search_revealer(&page);
    assert!(!revealer.reveals_child());
    WidgetExt::activate_action(&page, "search.move-next", Some(&false.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(
        revealer.reveals_child(),
        "the next match was looked for unseen"
    );
    activate(&page, "search.hide");
    assert!(!revealer.reveals_child());
    activate(&page, "page.begin-replace");
    assert!(revealer.reveals_child());
    activate(&page, "search.hide");
    assert_eq!(page.property::<String>("language-name"), "Plain Text");
    document.set_modified(false);
    window.destroy();
}

/// A page in no window has nowhere to show the print dialog: printing it
/// does nothing.
fn print_without_window() {
    let scratch = scratch();
    let document = Document::new(scratch.path());
    document.set_text("paper");
    let page = Page::new(&document, &fresh_settings());
    let before = gtk::Window::list_toplevels().len();
    completed("the print", {
        let page = page.clone();
        async move { page.print().await }
    });
    assert_eq!(gtk::Window::list_toplevels().len(), before);
    assert!(page.root().is_none());
}

/// The line and column the position label shows.
fn label_text(label: &PositionLabel) -> String {
    of_type::<gtk::Label>(label)
        .iter()
        .map(|part| part.label().to_string())
        .collect()
}

/// A jump shows the position over the text, a second within the moment
/// shows the new one and waits anew; the label fades, and is shown again at
/// once after; it is a status.
fn position_label() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_text("one\ntwo\nthree\n");
    fresh_settings()
        .set_boolean(setting::SHOW_LINE_NUMBERS, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let label = of_type::<PositionLabel>(&page)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the page has no position label"));
    assert_eq!(label.accessible_role(), gtk::AccessibleRole::Status);
    assert!(page.go_to("2"));
    assert!(label.is_visible());
    assert_eq!(label_text(&label), "Ln2, Col1");
    assert!(page.go_to("3:2"));
    assert_eq!(label_text(&label), "Ln3, Col2");
    until("the position fading", || !label.is_visible());
    assert!((label.opacity() - 1.0).abs() < f64::EPSILON);
    assert!(page.go_to("1"));
    assert!(label.is_visible());
    assert!((label.opacity() - 1.0).abs() < f64::EPSILON);
    document.set_modified(false);
    window.destroy();
    fresh_settings();
}

/// A position label ends while it waits to fade and after it faded once:
/// its wait and its fade end with it.
fn position_label_released() {
    let holder = gtk::Window::new();
    let label = glib::Object::new::<PositionLabel>();
    holder.set_child(Some(&label));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    label.show(4, 2);
    assert!(label.is_visible());
    until("the position fading", || !label.is_visible());
    label.show(5, 1);
    assert!(label.is_visible());
    assert_eq!(label_text(&label), "Ln5, Col1");
    let weak = label.downgrade();
    drop(label);
    holder.destroy();
    drop(holder);
    until("the label released", || weak.upgrade().is_none());
}

/// Every property of the page's settings, written, is the page's own
/// choice, read back as written and told by its source; an empty font is
/// the desktop's; a property that is none has no source.
fn every_setting() {
    let scratch = scratch();
    let document = Document::new(scratch.path());
    let settings = PageSettings::new(&fresh_settings(), &document);
    assert_eq!(settings.source("tab-width"), Some(Source::Preferences));
    assert_eq!(settings.property::<Option<String>>("custom-font"), None);
    let fonts = Rc::new(Cell::new(0));
    let told = fonts.clone();
    settings.connect_notify_local(Some("font"), move |_, _| told.set(told.get() + 1));
    let booleans = [
        ("use-system-font", false),
        ("insert-spaces-instead-of-tabs", true),
        ("show-line-numbers", true),
        ("show-right-margin", true),
        ("wrap-text", true),
        ("show-map", true),
        ("highlight-current-line", true),
        ("auto-indent", false),
        ("highlight-matching-brackets", false),
        ("implicit-trailing-newline", false),
    ];
    for (name, value) in booleans {
        settings.set_property(name, value);
        assert_eq!(settings.property::<bool>(name), value, "{name}");
        assert_eq!(settings.source(name), Some(Source::Page), "{name}");
    }
    settings.set_property("custom-font", "Monospace 13");
    assert_eq!(
        settings
            .property::<Option<String>>("custom-font")
            .as_deref(),
        Some("Monospace 13")
    );
    assert_eq!(settings.font(), "Monospace 13");
    assert_eq!(settings.property::<String>("font"), "Monospace 13");
    assert!(fonts.get() > 0, "the font's change is not told");
    settings.set_property("custom-font", "");
    assert_eq!(settings.font(), style::system_font());
    settings.set_property("right-margin-position", 100_u32);
    assert_eq!(settings.property::<u32>("right-margin-position"), 100);
    settings.set_property("tab-width", 4_u32);
    assert_eq!(settings.property::<u32>("tab-width"), 4);
    settings.set_property("indent-width", 2_i32);
    assert_eq!(settings.property::<i32>("indent-width"), 2);
    for name in [
        "custom-font",
        "right-margin-position",
        "tab-width",
        "indent-width",
    ] {
        assert_eq!(settings.source(name), Some(Source::Page), "{name}");
    }
    assert_eq!(settings.source("font"), None);
    assert_eq!(settings.source("no-such-setting"), None);
    let bare = glib::Object::new::<PageSettings>();
    assert_eq!(bare.source("tab-width"), None);
    assert_eq!(bare.settings(), Settings::default());
    assert_eq!(bare.font(), style::system_font());
}

/// Writes `path`, its parent made where missing.
fn written(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The `.editorconfig` files above a document set its page, the nearest
/// first up to the root, those that cannot be read or parsed passed over;
/// a document's path too long for them reads none. A modeline sets the
/// page and names its language, plain text included, unless its line is
/// longer than a modeline is looked for in.
fn discovered() {
    let scratch = scratch();
    let root = scratch.path();
    written(
        &root.join(".editorconfig"),
        "root = true\n[*]\nindent_size = 5\n",
    );
    written(&root.join("sub/.editorconfig"), "[*.txt]\ntab_width = 6\n");
    std::fs::create_dir_all(root.join("sub/deeper/.editorconfig"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    written(
        &root.join("sub/deeper/inner/.editorconfig"),
        "this line is no pair\n",
    );
    let drafts = root.join("drafts");
    let document = Document::for_file(
        &drafts,
        &gio::File::for_path(root.join("sub/deeper/inner/notes.txt")),
    );
    let settings = PageSettings::new(&fresh_settings(), &document);
    until("the files read", || {
        settings.property::<u32>("tab-width") == 6 && settings.property::<i32>("indent-width") == 5
    });
    assert_eq!(settings.source("tab-width"), Some(Source::EditorConfig));
    assert_eq!(settings.source("indent-width"), Some(Source::EditorConfig));
    document.set_text(&format!(
        "{} vim: set ts=3:\nshort\n# vim: set sw=2:\n",
        "x".repeat(5000)
    ));
    until("the short modeline read", || {
        settings.property::<i32>("indent-width") == 2
    });
    assert_eq!(
        settings.property::<u32>("tab-width"),
        6,
        "a modeline was read from a line longer than modelines are"
    );
    document.set_text("# vim: set ts=3 ft=rust:\n");
    until("the modeline read", || {
        settings.property::<u32>("tab-width") == 3 && is_language(&document, "rust")
    });
    assert_eq!(settings.source("tab-width"), Some(Source::Modeline));
    document.set_text("# vim: set ts=4 ft=rust:\n");
    until("the modeline read again", || {
        settings.property::<u32>("tab-width") == 4
    });
    assert!(is_language(&document, "rust"));
    document.set_text("# vim: set ts=5 ft=text:\n");
    until("plain text named", || {
        settings.property::<u32>("tab-width") == 5 && document.language().is_none()
    });
    document.set_text("# vim: set ts=6 ft=text:\n");
    until("plain text named again", || {
        settings.property::<u32>("tab-width") == 6
    });
    assert!(document.language().is_none());
    document.set_text("# vim: set ts=7 ft=no-such-language:\n");
    until("the modeline read", || {
        settings.property::<u32>("tab-width") == 7
    });
    assert!(document.language().is_none());
    let deep = format!("{}/notes.txt", "d".repeat(5000));
    let unreachable = Document::for_file(&drafts, &gio::File::for_path(root.join(deep)));
    let far = PageSettings::new(&fresh_settings(), &unreachable);
    ran_for(PAUSE);
    assert_eq!(far.source("indent-width"), Some(Source::Preferences));
    document.set_modified(false);
}

/// Page settings dropped with a read of the modelines pending end it;
/// settings whose document is gone read nothing for it and still answer,
/// and let go of what they followed; a read of `.editorconfig` files that
/// ends after its settings finds nobody.
fn released() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let preferences = fresh_settings();
    let document = Document::new(&drafts);
    let settings = PageSettings::new(&preferences, &document);
    document.insert_at_cursor("# vim: set ts=3:\n");
    let weak = settings.downgrade();
    drop(settings);
    assert!(weak.upgrade().is_none(), "the settings outlived their page");
    ran_for(PAUSE);
    let gone = Document::new(&drafts);
    let orphaned = PageSettings::new(&preferences, &gone);
    gone.insert_at_cursor("# vim: set ts=3:\n");
    let gone_weak = gone.downgrade();
    drop(gone);
    assert!(gone_weak.upgrade().is_none());
    ran_for(PAUSE);
    assert_eq!(orphaned.property::<u32>("tab-width"), 8);
    assert_eq!(orphaned.source("tab-width"), Some(Source::Preferences));
    let orphaned_weak = orphaned.downgrade();
    drop(orphaned);
    assert!(orphaned_weak.upgrade().is_none());
    let filed = Document::for_file(&drafts, &gio::File::for_path(scratch.path().join("x.txt")));
    let reading = PageSettings::new(&preferences, &filed);
    let reading_weak = reading.downgrade();
    drop(reading);
    assert!(reading_weak.upgrade().is_none());
    ran_for(PAUSE);
}

/// The page's font is the desktop's monospace font where the person chose
/// none, and follows it.
fn system_font() {
    let scratch = scratch();
    let document = Document::new(scratch.path());
    let settings = PageSettings::new(&fresh_settings(), &document);
    assert_eq!(settings.font(), style::system_font());
    let told = Rc::new(Cell::new(0));
    let count = told.clone();
    settings.connect_notify_local(Some("font"), move |_, _| count.set(count.get() + 1));
    let desktop = gio::Settings::new("org.gnome.desktop.interface");
    desktop
        .set_string("monospace-font-name", "Monospace 17")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the desktop's font followed", || {
        settings.font() == "Monospace 17" && told.get() > 0
    });
    assert_eq!(settings.property::<String>("font"), "Monospace 17");
    desktop.reset("monospace-font-name");
    until("the desktop's font reset", || {
        settings.font() != "Monospace 17"
    });
}
