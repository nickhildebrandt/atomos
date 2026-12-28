// SPDX-License-Identifier: GPL-3.0-or-later

//! The panels beside the text and over it: the properties of the visible
//! page, edited, and its document's counts; the open popover with its
//! recent documents, searched, gone through by key, chosen and forgotten,
//! and the words of each row; and printing, through GTK's print dialog to a
//! file, cancelled, failed and with settings that cannot be kept.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::utility_pane::{self, Presentation};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::typing;
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_journal::message::text_editor::{
    TEXT_EDITOR_DOCUMENT_NOT_PRINTED, TEXT_EDITOR_FOLDER_NOT_SHOWN,
};
use atomos_text_editor::application;
use atomos_text_editor::messages::{self, translated};
use atomos_text_editor::open_popover::OpenPopover;
use atomos_text_editor::properties::{self, Panel, Properties, Statistics};
use atomos_text_editor::recent::Recent;
use atomos_text_editor::recent_row::RecentRow;
use atomos_text_editor::window::Window;
use glib::translate::IntoGlib as _;
use sourceview5::prelude::*;

use super::{activate, descendants, drained, opened, page, said, scratch, session, until, window};

/// The tests of this part.
pub(super) fn panel_tests() -> Vec<Test> {
    vec![
        Test::new("properties_of_no_page_show_nothing", nothing_shown),
        Test::new(
            "the_properties_panel_counts_and_edits_the_page",
            panel_edits,
        ),
        Test::new(
            "the_properties_and_the_folder_fit_the_pane_s_narrowest_width",
            panes_fit,
        ),
        Test::new(
            "the_counts_are_written_whole_in_the_harness_s_numbers",
            counts_written,
        ),
        Test::new("a_remote_document_s_folder_failing_is_said", remote_folder),
        Test::new("a_draft_has_no_folder_to_open", draft_folder),
        Test::new("a_file_s_folder_is_shown_by_the_file_manager", file_folder),
        Test::new("an_open_popover_without_documents_says_so", popover_alone),
        Test::new("the_open_popover_searches_and_opens", popover_searches),
        Test::new("the_open_popover_is_gone_through_by_key", popover_keys),
        Test::new(
            "a_recent_document_says_its_name_place_and_age",
            recent_words,
        ),
        Test::new("a_document_is_printed_to_a_file", printed),
        Test::new("a_cancelled_print_prints_nothing", print_cancelled),
        Test::new("a_print_that_cannot_be_written_is_said", print_failed),
        Test::new("print_settings_that_cannot_be_kept_are_said", print_unkept),
    ]
}

/// The window's properties panel.
fn panel_of(window: &Window) -> Panel {
    descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<Panel>().ok())
        .unwrap_or_else(|| panic!("the window has no properties panel"))
}

/// The first descendant of `root` of type `T`.
fn first_of<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {} under {}", T::static_type(), root.type_()))
}

/// The alert the window shows, headed `heading`: its body, once the alert
/// has closed.
fn alert_body(window: &Window, heading: Message) -> String {
    until("the alert", || window.visible_dialog().is_some());
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert is shown"));
    assert_eq!(
        dialog.heading().as_deref(),
        Some(translated(heading).as_str())
    );
    let body = dialog.body().to_string();
    // A window destroyed while its alert still closes is never freed:
    // the alert is waited for to the end of its closing.
    let closed = Rc::new(std::cell::Cell::new(false));
    let ended = Rc::clone(&closed);
    dialog.connect_closed(move |_| ended.set(true));
    dialog.close();
    until("the alert closed", || closed.get());
    body
}

/// Properties of no page are empty, change nothing when edited, and count
/// nothing; a panel of no page shows no page, and a row of no list no
/// document.
fn nothing_shown() {
    let properties = Properties::default();
    assert_eq!(properties.page(), None);
    assert_eq!(properties.name(), "");
    assert_eq!(properties.directory(), "");
    assert!(!properties.can_open());
    assert_eq!(properties.language_name(), translated(messages::PLAIN_TEXT));
    assert_eq!(properties.encoding_index(), gtk::INVALID_LIST_POSITION);
    assert_eq!(properties.newline_index(), gtk::INVALID_LIST_POSITION);
    assert_eq!(properties.indent_style_index(), gtk::INVALID_LIST_POSITION);
    assert!(!properties.auto_indent());
    properties.set_encoding_index(0);
    properties.set_newline_index(0);
    properties.set_indent_style_index(0);
    properties.set_auto_indent(true);
    assert_eq!(properties.encoding_index(), gtk::INVALID_LIST_POSITION);
    assert!(
        !properties.auto_indent(),
        "a page that is not there indents"
    );
    properties.indent_width().set_value(5.0);
    assert!(
        (properties.indent_width().value() - 5.0).abs() < f64::EPSILON,
        "the spin row's own value is kept"
    );
    assert_eq!(properties.page(), None);
    assert_eq!(Properties::new().page(), None);

    let row = RecentRow::default();
    assert_eq!(row.item(), None);
    assert_eq!(row.position(), None, "a row of no list has no position");
    assert_eq!(row.query(), "");

    let statistics = Statistics::default();
    assert_eq!(statistics.document(), None);
    assert!(!statistics.active());
    assert_eq!(
        (
            statistics.n_chars(),
            statistics.n_lines(),
            statistics.n_words()
        ),
        (0, 0, 0)
    );

    for panel in [Panel::default(), Panel::new()] {
        assert_eq!(panel.page(), None);
        assert_eq!(panel.properties().page(), None);
        assert!(!panel.properties().can_open());
    }
}

/// Verifies: R23.7 (a utility pane is between 280 and 360 `sp` wide
/// beside the content) for the Text Editor's two panes, whose content the
/// pane would scroll sideways were it wider. Technique: boundary-value
/// analysis at the pane's narrowest width, at the default text scale,
/// where one `sp` is one pixel. Oracle: each pane's content asks for no
/// more than `utility_pane::MINIMUM_WIDTH`, shown beside the text.
fn panes_fit() {
    let window = window();
    activate(&window, "win.toggle-properties");
    drained();
    for pane in [
        window.properties_utility_pane(),
        window.folder_utility_pane(),
    ] {
        let content = pane
            .pane()
            .unwrap_or_else(|| panic!("{}: no pane", pane.title()));
        let (minimum, ..) = content.measure(gtk::Orientation::Horizontal, -1);
        assert!(
            f64::from(minimum) <= utility_pane::MINIMUM_WIDTH,
            "{}: {minimum}",
            pane.title()
        );
    }
    let properties = window.properties_utility_pane();
    assert!(properties.open() && properties.presentation() == Presentation::Beside);
}

/// The panel shown beside a draft counts its text, keeps the counts current
/// while it is shown, and writes the encoding, line ends and indentation
/// chosen in it to the document and the page.
fn panel_edits() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_text("one two three\nfour");
    activate(&window, "win.toggle-properties");
    let panel = panel_of(&window);
    assert_eq!(panel.page().as_ref(), Some(&page));
    panel.set_page(Some(&page));
    let properties = panel.properties();
    let statistics = properties.statistics();
    until("the panel counting", || {
        statistics.active() && statistics.n_words() == 4
    });
    assert_eq!(statistics.n_chars(), 18);
    assert_eq!(statistics.n_lines(), 2);
    assert_eq!(statistics.n_spaces(), 3);
    assert_eq!(statistics.n_printable(), 15);
    assert_eq!(statistics.document().as_ref(), Some(&document));
    // A count asked for while one is due replaces the one due.
    document.insert(&mut document.end_iter(), " five");
    statistics.reload();
    until("the new count", || statistics.n_words() == 5);

    assert_eq!(properties.name(), properties::NO_NAME);
    assert_eq!(properties.directory(), translated(messages::DRAFT));
    assert!(!properties.can_open());

    let latin = properties::encodings()
        .iter()
        .position(|(charset, _)| charset == "ISO-8859-15")
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no ISO-8859-15 among the encodings"));
    properties.set_encoding_index(latin);
    assert_eq!(document.charset(), "ISO-8859-15");
    assert_eq!(properties.encoding_index(), latin);
    properties.set_encoding_index(latin);
    assert_eq!(
        document.charset(),
        "ISO-8859-15",
        "choosing it again keeps it"
    );

    properties.set_newline_index(1);
    assert_eq!(document.newline_type(), sourceview5::NewlineType::CrLf);
    assert_eq!(properties.newline_index(), 1);

    let settings = page.page_settings();
    properties.set_indent_style_index(1);
    assert!(!settings.property::<bool>("insert-spaces-instead-of-tabs"));
    assert_eq!(properties.indent_style_index(), 1);
    properties.set_indent_style_index(0);
    assert!(settings.property::<bool>("insert-spaces-instead-of-tabs"));
    properties.set_indent_style_index(0);
    properties.set_indent_style_index(7);
    assert!(
        settings.property::<bool>("insert-spaces-instead-of-tabs"),
        "a position past the list changes nothing"
    );

    let indenting = properties.auto_indent();
    properties.set_auto_indent(!indenting);
    assert_eq!(settings.property::<bool>("auto-indent"), !indenting);
    properties.set_auto_indent(!indenting);
    assert_eq!(properties.auto_indent(), !indenting);

    properties.tab_width().set_value(6.0);
    assert_eq!(settings.property::<u32>("tab-width"), 6);
    properties.indent_width().set_value(3.0);
    assert_eq!(settings.property::<i32>("indent-width"), 3);
    properties.indent_width().set_value(6.0);
    assert_eq!(
        settings.property::<i32>("indent-width"),
        -1,
        "an indentation as wide as a tab is written as the tab width"
    );
    properties.indent_width().set_value(6.4);
    assert_eq!(
        settings.property::<i32>("indent-width"),
        -1,
        "a part of a column changes no width"
    );

    activate(&window, "win.toggle-properties");
    until("the counts resting", || !statistics.active());
    document.set_modified(false);
    window.destroy();
}

/// The subtitle of the panel's row `id`.
fn row_subtitle(panel: &Panel, id: &str) -> String {
    descendants(panel.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(id))
        .and_downcast::<adw::ActionRow>()
        .and_then(|row| row.subtitle())
        .map_or_else(
            || panic!("the panel has no row {id} with a subtitle"),
            |subtitle| subtitle.to_string(),
        )
}

/// Requirement: each of the panel's four rows says its count whole, in
/// the numbers of the harness's locale, the C locale's, which groups no
/// digits. Technique: equivalence classes -- a count of five digits in
/// each of the four rows. Oracle: the count the document was filled with.
/// Under C a raw number and the one writer of a count (CONTRIBUTING §5d
/// rule 55) write the same, so this test does not tell them apart: the
/// counts in a grouping locale, German "12.345", wait for a window test
/// under a compiled `de_DE` (roadmap M22.628, open; 04-picturefidelity).
fn counts_written() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_text(&"w\n".repeat(12_345));
    activate(&window, "win.toggle-properties");
    let panel = panel_of(&window);
    let statistics = panel.properties().statistics();
    until("the panel counting", || {
        statistics.active() && statistics.n_words() == 12_345
    });
    drained();
    assert_eq!(atomos_desktop_kit::numbers::group_separator(), None);
    assert_eq!(row_subtitle(&panel, "words"), "12345");
    assert_eq!(row_subtitle(&panel, "chars"), "12345");
    assert_eq!(row_subtitle(&panel, "all_chars"), "24690");
    assert_eq!(row_subtitle(&panel, "lines"), "12345");
    activate(&window, "win.toggle-properties");
    until("the counts resting", || !statistics.active());
    document.set_modified(false);
    window.destroy();
}

/// A document whose file is remote names it and its folder by address;
/// its folder cannot be shown by GTK's launcher, which is said in an alert
/// and in the journal as a warning.
fn remote_folder() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.source().set_location(Some(&gio::File::for_uri(
        "sftp://example.org/home/ann/a%20b.txt",
    )));
    activate(&window, "win.toggle-properties");
    let panel = panel_of(&window);
    let properties = panel.properties();
    assert_eq!(properties.name(), "a b.txt");
    assert_eq!(properties.directory(), "sftp://example.org/home/ann");
    assert!(properties.can_open());
    activate(&panel, "panel.open-folder");
    assert_eq!(
        alert_body(&window, properties::OPEN_FOLDER_FAILED),
        "the folder could not be opened"
    );
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_FOLDER_NOT_SHOWN));
    assert_eq!(failure.priority, Priority::Warning);
    activate(&window, "win.toggle-properties");
    document.set_modified(false);
    window.destroy();
}

/// The file manager's D-Bus interface, as GTK's file launcher calls it.
const FILE_MANAGER: &str = "org.freedesktop.FileManager1";

/// The file manager's interface, its one method GTK calls.
const FILE_MANAGER_INTERFACE: &str = r#"<node>
  <interface name="org.freedesktop.FileManager1">
    <method name="ShowItems">
      <arg type="as" name="uris" direction="in"/>
      <arg type="s" name="startup_id" direction="in"/>
    </method>
  </interface>
</node>"#;

/// A file's folder is shown by the file manager on the session bus, which
/// is asked for the file itself; nothing is said.
fn file_folder() {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let node = gio::DBusNodeInfo::for_xml(FILE_MANAGER_INTERFACE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let interface = node
        .lookup_interface(FILE_MANAGER)
        .unwrap_or_else(|| panic!("no {FILE_MANAGER} interface"));
    let asked: Rc<RefCell<Vec<String>>> = Rc::default();
    let heard = Rc::clone(&asked);
    let registration = bus
        .register_object("/org/freedesktop/FileManager1", &interface)
        .method_call(move |_, _, _, _, method, parameters, invocation| {
            if method == "ShowItems"
                && let Some((uris, _)) = parameters.get::<(Vec<String>, String)>()
            {
                heard.borrow_mut().extend(uris);
            }
            invocation.return_value(None);
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let on_bus = Rc::new(std::cell::Cell::new(false));
    let acquired = Rc::clone(&on_bus);
    let name_owner = gio::bus_own_name_on_connection(
        &bus,
        FILE_MANAGER,
        gio::BusNameOwnerFlags::NONE,
        move |_, _| acquired.set(true),
        |_, _| {},
    );
    until("the file manager on the bus", || on_bus.get());

    let scratch = scratch();
    let window = window();
    let (page, file) = opened(&window, scratch.path(), "shown.txt", b"shown\n");
    activate(&window, "win.toggle-properties");
    let panel = panel_of(&window);
    assert_eq!(panel.properties().name(), "shown.txt");
    assert_eq!(
        panel.properties().directory(),
        scratch.path().to_string_lossy()
    );
    activate(&panel, "panel.open-folder");
    until("the file manager asked", || !asked.borrow().is_empty());
    assert_eq!(*asked.borrow(), [file.uri().to_string()]);
    drained();
    assert!(
        window.visible_dialog().is_none(),
        "a folder shown was said to fail"
    );
    activate(&window, "win.toggle-properties");
    page.document().set_modified(false);
    window.destroy();
    gio::bus_unown_name(name_owner);
    bus.unregister_object(registration)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A draft has no folder: the panel's command is off, and the properties
/// refuse to open one.
fn draft_folder() {
    let window = window();
    let page = page(&window);
    let properties = Properties::new();
    properties.set_page(Some(&page));
    assert_eq!(properties.page().as_ref(), Some(&page));
    let result: Rc<RefCell<Option<Result<(), properties::Error>>>> = Rc::default();
    let kept = Rc::clone(&result);
    let asking = properties.clone();
    glib::spawn_future_local(async move {
        kept.replace(Some(asking.open_folder(None).await));
    });
    until("the answer", || result.borrow().is_some());
    assert!(
        matches!(result.take(), Some(Err(properties::Error::NoFile))),
        "a draft's folder was opened"
    );
    properties.set_page(None::<&atomos_text_editor::page::Page>);
    window.destroy();
}

/// An open popover of no documents shows the empty state, its search off;
/// with a model it lists the model's documents, and none where the search
/// matches none; its Up does nothing outside a window.
fn popover_alone() {
    let popover = OpenPopover::default();
    let stack: adw::ViewStack = first_of(&popover);
    let entry: gtk::SearchEntry = first_of(&popover);
    assert_eq!(popover.model(), None);
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    assert!(!entry.is_sensitive());
    entry.set_text("lonely");
    assert_eq!(popover.query(), "lonely");
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    popover.set_model(None::<&gio::ListModel>);

    let store = gio::ListStore::new::<Recent>();
    store.append(&Recent::draft("draft-one", "A lonely draft"));
    popover.set_model(Some(store.upcast_ref::<gio::ListModel>()));
    assert!(entry.is_sensitive());
    assert_eq!(stack.visible_child_name().as_deref(), Some("recent"));
    entry.set_text("zzqqxx");
    assert_eq!(stack.visible_child_name().as_deref(), Some("no-results"));
    store.append(&Recent::draft("draft-two", "zzqqxx"));
    assert_eq!(
        stack.visible_child_name().as_deref(),
        Some("recent"),
        "a document added to the model is ranked"
    );
    popover.set_model(None::<&gio::ListModel>);
    store.remove_all();
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    WidgetExt::activate_action(&popover, "open-popover.move-up", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(OpenPopover::new().model(), None);
}

/// Whether the session lists `file` among its recent documents.
fn recently_used(file: &gio::File) -> bool {
    let recents = session().recents();
    (0..recents.n_items())
        .filter_map(|index| recents.item(index).and_downcast::<Recent>())
        .any(|recent| recent.file().is_some_and(|known| known.equal(file)))
}

/// The keys of the open popover's entries, sorted: a file's address, a
/// draft's name.
fn recent_keys() -> Vec<String> {
    let recents = session().recents();
    let mut keys: Vec<String> = (0..recents.n_items())
        .filter_map(|index| recents.item(index).and_downcast::<Recent>())
        .map(|recent| recent.key())
        .collect();
    keys.sort();
    keys
}

/// Files of `names` opened in `window` and closed again: the open
/// popover's only entries, every entry the tests before left -- a file of
/// the history, a draft -- forgotten first. The history is the process's,
/// and a search matches a document's folder as well as its name: files
/// other tests left under `CARGO_TARGET_TMPDIR` matched "quokka" by their
/// folder in the coverage build of a checkout named `atomos-qa-6` -- its
/// `qa`, `continuous`, the two `socket`s of the build directory's name and
/// its `address` -- and the search's list held them beside this test's own
/// (QA's stage 2 on d338ac3132, 2026-12-23).
fn closed_files(window: &Window, scratch: &Path, names: &[&str]) -> Vec<gio::File> {
    // The drafts first, by their names -- a draft of a file is keyed by the
    // file, and stands in the list for the file's entry of the history --
    // then the history's files.
    let recents = session().recents();
    let drafts: Vec<String> = (0..recents.n_items())
        .filter_map(|index| recents.item(index).and_downcast::<Recent>())
        .filter_map(|recent| recent.draft_id())
        .collect();
    for draft in drafts {
        session().forget(&draft);
    }
    for key in recent_keys() {
        session().forget(&key);
    }
    assert_eq!(recent_keys(), Vec::<String>::new());
    let files: Vec<gio::File> = names
        .iter()
        .map(|name| {
            let (_, file) = opened(window, scratch, name, b"recent text\n");
            activate(window, "win.close-current-page");
            until("the page closing", || {
                !window.pages().iter().any(|shown| {
                    shown
                        .document()
                        .file()
                        .is_some_and(|known| known.equal(&file))
                })
            });
            file
        })
        .collect();
    until("the files listed", || files.iter().all(recently_used));
    let mut addresses: Vec<String> = files.iter().map(|file| file.uri().to_string()).collect();
    addresses.sort();
    assert_eq!(recent_keys(), addresses, "the files alone are listed");
    files
}

/// The window's open popover, shown.
fn shown_popover(window: &Window) -> OpenPopover {
    let popover: OpenPopover = first_of(window);
    // A popover that hides itself asks the compositor for a grab, which
    // needs an input event's serial; the headless display has none.
    popover.set_autohide(false);
    popover.popup();
    until("the popover shown", || popover.is_mapped());
    popover
}

/// The recent documents the popover's list shows, by title.
fn shown_titles(popover: &OpenPopover) -> Vec<String> {
    let list: gtk::ListView = first_of(popover);
    let model = list
        .model()
        .unwrap_or_else(|| panic!("the list has no model"));
    (0..model.n_items())
        .filter_map(|position| model.item(position).and_downcast::<Recent>())
        .map(|recent| recent.title())
        .collect()
}

/// The row the popover's list shows for the document titled `title`.
fn popover_row(popover: &OpenPopover, title: &str) -> Option<RecentRow> {
    descendants(popover.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<RecentRow>().ok())
        .find(|row| row.item().is_some_and(|item| item.title() == title))
}

/// The texts of a row's title, directory and age, and whether its title and
/// directory are highlighted.
fn row_texts(row: &RecentRow) -> Vec<(String, bool)> {
    descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Inscription>().ok())
        .map(|inscription| {
            (
                inscription.text().unwrap_or_default().to_string(),
                inscription.attributes().is_some(),
            )
        })
        .collect()
}

/// The byte ranges a row's inscription of `text` sets in bold.
fn bold_ranges(row: &RecentRow, text: &str) -> Vec<(u32, u32)> {
    descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Inscription>().ok())
        .filter(|inscription| inscription.text().as_deref() == Some(text))
        .filter_map(|inscription| inscription.attributes())
        .flat_map(|attributes| attributes.attributes())
        .filter(|attribute| attribute.type_() == gtk::pango::AttrType::Weight)
        .map(|attribute| (attribute.start_index(), attribute.end_index()))
        .collect()
}

/// The row of `name` in `popover`, once it shows `name` beside its folder
/// `folder`, with what matched, the bytes `bold` of the name, in bold and
/// nothing else.
fn highlighted_row(
    popover: &OpenPopover,
    name: &str,
    folder: &Path,
    bold: (u32, u32),
) -> RecentRow {
    let folder = folder.to_string_lossy().into_owned();
    until("the rows highlighted", || {
        popover_row(popover, name).is_some_and(|row| {
            let texts = row_texts(&row);
            texts.contains(&(name.to_owned(), true)) && texts.contains(&(folder.clone(), false))
        })
    });
    let row = popover_row(popover, name).unwrap_or_else(|| panic!("no row of {name}"));
    assert_eq!(
        bold_ranges(&row, name),
        [bold],
        "what matched is bold, and nothing else"
    );
    row
}

/// The popover lists closed files with their names and folders, narrows the
/// list as the search is typed -- in the same turn, before the next key or
/// Enter -- and highlights it, lists a document that matches by its folder
/// alone after those that match by name, says where nothing matches, opens
/// the best match on Enter and a row on its activation, and forgets a
/// document through its row's button.
fn popover_searches() {
    let scratch = scratch();
    let window = window();
    // "quokka" lies in this folder's name, its letters apart.
    let folder = scratch.path().join("quiet-old-kakapo-kiwi-area");
    std::fs::create_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let files = closed_files(
        &window,
        scratch.path(),
        &[
            "quokka-alpha.txt",
            "quokka-beta.txt",
            "quokka-gamma.txt",
            "quiet-old-kakapo-kiwi-area/notes.txt",
        ],
    );
    let popover = shown_popover(&window);
    let entry: gtk::SearchEntry = first_of(&popover);
    let stack: adw::ViewStack = first_of(&popover);
    assert_eq!(stack.visible_child_name().as_deref(), Some("recent"));
    let chosen: Rc<RefCell<Vec<String>>> = Rc::default();
    let heard = Rc::clone(&chosen);
    let handler = popover.connect_recent_activated(move |_, recent| {
        heard.borrow_mut().push(recent.title());
    });

    entry.set_text("quokka");
    assert_eq!(popover.query(), "quokka");
    let titles = shown_titles(&popover);
    let Some((by_folder, by_name)) = titles.split_last() else {
        panic!("the search listed nothing");
    };
    let mut by_name = by_name.to_vec();
    by_name.sort();
    assert_eq!(
        by_name,
        ["quokka-alpha.txt", "quokka-beta.txt", "quokka-gamma.txt"]
    );
    assert_eq!(by_folder, "notes.txt", "a folder's match ranks last");
    // Forgotten, so that the narrower searches below match the three
    // quokka files alone: their letters could lie in notes.txt's folder
    // too, wherever the scratch directory lies.
    session().forget(&files[3].uri());
    assert_eq!(shown_titles(&popover).len(), 3);
    let row = highlighted_row(&popover, "quokka-alpha.txt", scratch.path(), (0, 6));
    assert_eq!(
        row.tooltip_text().as_deref(),
        Some(
            scratch
                .path()
                .join("quokka-alpha.txt")
                .to_string_lossy()
                .as_ref()
        )
    );
    assert!(row.position().is_some());

    entry.set_text("zzqqxxjj");
    assert_eq!(stack.visible_child_name().as_deref(), Some("no-results"));
    // A search far longer than any name -- and than the words the matching
    // reads, 128 characters each -- is kept as typed and matches nothing:
    // the matching bounds its own work. (An entry holds at most 65535
    // characters.)
    let long = "q".repeat(4096);
    entry.set_text(&long);
    assert_eq!(popover.query(), long);
    assert_eq!(stack.visible_child_name().as_deref(), Some("no-results"));

    entry.set_text("quokka-beta");
    assert_eq!(shown_titles(&popover), ["quokka-beta.txt"]);
    assert!(typing::enter(&entry));
    until("the best match opened", || {
        window.visible_page().is_some_and(|shown| {
            shown
                .document()
                .file()
                .is_some_and(|known| known.equal(&files[1]))
        })
    });
    assert_eq!(*chosen.borrow(), ["quokka-beta.txt"]);
    assert_eq!(entry.text(), "", "choosing empties the search");
    until("the popover closed", || !popover.is_visible());

    let popover = shown_popover(&window);
    entry.set_text("quokka-gamma");
    let list: gtk::ListView = first_of(&popover);
    list.emit_by_name::<()>("activate", &[&0_u32]);
    until("the row opened", || {
        window.visible_page().is_some_and(|shown| {
            shown
                .document()
                .file()
                .is_some_and(|known| known.equal(&files[2]))
        })
    });
    assert_eq!(*chosen.borrow(), ["quokka-beta.txt", "quokka-gamma.txt"]);

    let popover = shown_popover(&window);
    entry.set_text("quokka-alpha");
    let row = highlighted_row(&popover, "quokka-alpha.txt", scratch.path(), (0, 12));
    let remove: gtk::Button = first_of(&row);
    remove.emit_clicked();
    until("the file forgotten", || !recently_used(&files[0]));
    // The others are open, so the popover lists no document now.
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    popover.disconnect(handler);
    popover.popdown();
    for page in window.pages() {
        page.document().set_modified(false);
    }
    for file in &files {
        session().forget(&file.uri());
    }
    window.destroy();
}

/// The search key controller the popover gives its entry.
fn down_key(entry: &gtk::SearchEntry) -> gtk::EventControllerKey {
    let controllers = entry.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerKey>()
        })
        .rfind(|keys| keys.propagation_phase() == gtk::PropagationPhase::Capture)
        .unwrap_or_else(|| panic!("the search has no key controller"))
}

/// Presses Down in the search; whether the popover took it.
fn press_down(entry: &gtk::SearchEntry) -> bool {
    down_key(entry).emit_by_name::<bool>(
        "key-pressed",
        &[
            &gtk::gdk::Key::Down.into_glib(),
            &0_u32,
            &gtk::gdk::ModifierType::empty(),
        ],
    )
}

/// The position of the row that holds the window's focus, if one does.
fn focused_position(window: &Window) -> Option<u32> {
    let focus = GtkWindowExt::focus(window)?;
    let row = focus
        .ancestor(RecentRow::static_type())
        .and_downcast::<RecentRow>()
        .or_else(|| {
            descendants(&focus)
                .into_iter()
                .find_map(|widget| widget.downcast::<RecentRow>().ok())
        })?;
    row.position()
}

/// Whether the window's focus is `widget` or inside it.
fn focus_in(window: &Window, widget: &impl IsA<gtk::Widget>) -> bool {
    GtkWindowExt::focus(window)
        .is_some_and(|focus| focus.is_ancestor(widget) || focus == *widget.upcast_ref())
}

/// Down moves from the search into the list where it has rows; Up moves up
/// the list, from a row's button as from the row, and from the first row
/// back to the search; outside the list Up leaves the focus.
fn popover_keys() {
    let scratch = scratch();
    let window = window();
    let files = closed_files(
        &window,
        scratch.path(),
        &["wombat-one.txt", "wombat-two.txt"],
    );
    let popover = shown_popover(&window);
    let entry: gtk::SearchEntry = first_of(&popover);
    let list: gtk::ListView = first_of(&popover);
    until("the search focused", || focus_in(&window, &entry));

    entry.set_text("zzqqxxjj");
    assert!(!press_down(&entry), "Down moved into an empty list");
    WidgetExt::activate_action(&popover, "open-popover.move-up", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        focus_in(&window, &entry),
        "Up outside the list moved the focus"
    );

    entry.set_text("wombat");
    assert_eq!(shown_titles(&popover).len(), 2);
    assert!(press_down(&entry), "Down did not move into the list");
    until("the first row focused", || {
        focused_position(&window) == Some(0)
    });
    WidgetExt::activate_action(&list, "open-popover.move-up", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the search focused again", || focus_in(&window, &entry));

    assert!(press_down(&entry));
    until("the first row focused", || {
        focused_position(&window) == Some(0)
    });
    list.scroll_to(1, gtk::ListScrollFlags::FOCUS, None);
    until("the second row focused", || {
        focused_position(&window) == Some(1)
    });
    WidgetExt::activate_action(&list, "open-popover.move-up", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the first row focused", || {
        focused_position(&window) == Some(0)
    });

    let second = shown_titles(&popover)
        .get(1)
        .cloned()
        .unwrap_or_else(|| panic!("the list has no second row"));
    let row = popover_row(&popover, &second).unwrap_or_else(|| panic!("no row of {second}"));
    let remove: gtk::Button = first_of(&row);
    assert!(remove.grab_focus(), "the row's button took no focus");
    assert_eq!(focused_position(&window), Some(1));
    WidgetExt::activate_action(&list, "open-popover.move-up", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the first row focused", || {
        focused_position(&window) == Some(0)
    });

    popover.popdown();
    for file in &files {
        session().forget(&file.uri());
    }
    window.destroy();
}

/// How long ago `days` days and `minutes` minutes before now is, in words.
fn age_of(days: i32, minutes: i32) -> (glib::DateTime, String) {
    let used = glib::DateTime::now_local()
        .and_then(|now| now.add_days(-days))
        .and_then(|then| then.add_minutes(-minutes))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let recent = Recent::new(&gio::File::for_path("/srv/aged.txt"), Some(&used));
    (used, recent.age())
}

/// A recent document is titled by its file's name, or its address where
/// it has none, placed by its folder
/// (an address where the file is remote, nothing where it has none), keyed
/// by its address, and aged in words; a draft is placed as a draft and
/// keyed by its name; each property tells a change only.
fn recent_words() {
    let remote = Recent::new(
        &gio::File::for_uri("sftp://example.org/home/ann/notes.txt"),
        None,
    );
    assert_eq!(remote.title(), "notes.txt");
    assert_eq!(remote.directory(), "sftp://example.org/home/ann");
    assert_eq!(remote.location(), "sftp://example.org/home/ann/notes.txt");
    assert_eq!(remote.key(), "sftp://example.org/home/ann/notes.txt");
    assert_eq!(remote.age(), "", "an age not known has no words");

    let root = Recent::new(&gio::File::for_path("/"), None);
    assert_eq!(root.title(), "/");
    assert_eq!(root.directory(), "", "the root is in no folder");
    assert_eq!(root.location(), "/");

    // An address GIO reads no path of has no base name: titled by itself.
    let unnamed = gio::File::for_uri("x-atomos-test:%2F");
    assert_eq!(unnamed.basename(), None);
    assert_eq!(Recent::new(&unnamed, None).title(), "x-atomos-test:%2F");

    let draft = Recent::draft("draft-id", "Shopping list");
    assert_eq!(draft.directory(), translated(messages::DRAFT));
    assert_eq!(draft.key(), "draft-id");
    assert_eq!(draft.location(), "");
    let told: Rc<RefCell<Vec<String>>> = Rc::default();
    let heard = Rc::clone(&told);
    draft.connect_notify_local(None, move |_, spec| {
        heard.borrow_mut().push(spec.name().to_owned());
    });
    draft.set_draft_id(Some("draft-id"));
    draft.set_title("Shopping list");
    draft.set_used(None::<&glib::DateTime>);
    draft.set_is_modified(false);
    assert_eq!(
        *told.borrow(),
        Vec::<String>::new(),
        "an unchanged value was told"
    );
    let keywords = draft.keywords();
    assert_eq!(draft.keywords(), keywords, "the keywords are kept");
    draft.set_title("Groceries");
    assert_ne!(draft.keywords(), keywords, "the keywords follow the title");
    draft.set_draft_id(Some("other-id"));
    assert_eq!(draft.key(), "other-id");
    draft.set_is_modified(true);
    assert!(draft.is_modified());
    // A setter's notifications are queued while it runs and told after it,
    // in GLib's order, not the setter's.
    let mut told = told.take();
    told.sort();
    assert_eq!(
        told,
        ["draft-id", "is-modified", "key", "title"],
        "each change was told once"
    );

    assert_eq!(age_of(0, 0).1, translated(messages::JUST_NOW));
    assert_eq!(age_of(0, 60).1, translated(messages::AN_HOUR_AGO));
    // Earlier the same day and later than an hour ago, at a fixed noon, so
    // that the test holds in the first hours of a day too.
    let noon = glib::DateTime::from_local(2026, 6, 15, 12, 0, 0.0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let morning = noon
        .add_minutes(-91)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        atomos_text_editor::recent::age_at(&morning, &noon),
        translated(atomos_text_editor::recent::TODAY)
    );
    let night = noon
        .add_hours(-13)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        atomos_text_editor::recent::age_at(&night, &noon),
        translated(messages::YESTERDAY)
    );
    assert_eq!(age_of(1, 0).1, translated(messages::YESTERDAY));
    let (used, words) = age_of(3, 0);
    assert_eq!(Some(words.as_str()), used.format("%A").ok().as_deref());
    let (used, words) = age_of(40, 0);
    assert_eq!(Some(words.as_str()), used.format("%OB").ok().as_deref());
    assert_eq!(age_of(400, 0).1, translated(messages::A_YEAR_AGO));
    assert_eq!(
        age_of(3 * 365, 0).1,
        messages::counted(messages::YEARS_AGO, 3, &["3"])
    );
    assert_eq!(
        age_of(-1, 0).1,
        "",
        "an age ahead of the clock has no words"
    );
    // The first moment of the calendar, written fourteen hours east, lies
    // before it in any zone west of that: it has no local time.
    let east = glib::TimeZone::from_offset(14 * 3600);
    let first = glib::DateTime::new(&east, 1, 1, 1, 0, 0, 0.0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let ancient = Recent::new(&gio::File::for_path("/srv/ancient.txt"), Some(&first));
    assert_eq!(ancient.age(), "", "a time with no local time has no words");
}

/// The printer GTK's file backend prints to, by its name.
const PRINT_TO_FILE: &str = "Print to File";

/// The print settings the program keeps, written where it reads them: to
/// print to a PostScript file `printed` in `directory`, whose comments
/// count its pages.
fn keep_print_settings(directory: &Path) {
    let settings = gtk::PrintSettings::new();
    settings.set_printer(PRINT_TO_FILE);
    settings.set("output-file-format", Some("ps"));
    settings.set("output-dir", Some(&gio::File::for_path(directory).uri()));
    settings.set("output-basename", Some("printed"));
    settings.set(
        "output-uri",
        Some(&gio::File::for_path(directory.join("printed.ps")).uri()),
    );
    let setup = gtk::PageSetup::new();
    setup.set_orientation(gtk::PageOrientation::Landscape);
    let kept = application::data_directory();
    std::fs::create_dir_all(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .to_file(kept.join("print-settings"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    setup
        .to_file(kept.join("page-setup"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Readable by others as written here: the program keeps them privately.
    for name in ["print-settings", "page-setup"] {
        std::fs::set_permissions(kept.join(name), std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

/// Whether the kept file `name` is readable by its owner alone.
fn kept_privately(name: &str) -> bool {
    std::fs::metadata(application::data_directory().join(name)).is_ok_and(|metadata| {
        let mode = metadata.permissions().mode() & 0o777;
        mode & 0o700 == mode
    })
}

/// Removes what the program keeps of printing.
fn forget_print_settings() {
    let kept = application::data_directory();
    if kept.is_dir() {
        std::fs::remove_dir_all(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    } else if kept.exists() {
        std::fs::remove_file(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

/// GTK's print dialog over `window`, where it is shown. Another window's
/// may be open: a test that only reaches the print action leaves it.
fn print_dialog(window: &Window) -> Option<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .find(|shown| {
            shown.type_().name() == "GtkPrintUnixDialog"
                && shown.is_visible()
                && shown.transient_for().as_ref() == Some(window.upcast_ref())
        })
}

/// The name of the printer the dialog has chosen, if any.
fn chosen_printer(dialog: &gtk::Window) -> Option<String> {
    dialog
        .property::<Option<glib::Object>>("selected-printer")
        .map(|printer| printer.property::<String>("name"))
}

/// Asks `page` of `window` to print, and waits for GTK's dialog with the
/// file printer chosen from the kept settings.
fn print_dialog_of(window: &Window, page: &atomos_text_editor::page::Page) -> gtk::Window {
    activate(page, "page.print");
    until("the print dialog", || {
        print_dialog(window)
            .is_some_and(|dialog| chosen_printer(&dialog).as_deref() == Some(PRINT_TO_FILE))
    });
    let dialog = print_dialog(window).unwrap_or_else(|| panic!("the print dialog closed"));
    until("the print dialog laid out", || {
        dialog.is_mapped() && dialog.width() > 0
    });
    dialog
}

/// Answers the print dialog as its Print button does.
fn print_with(dialog: &gtk::Window) {
    dialog.emit_by_name::<()>("response", &[&gtk::ResponseType::Ok.into_glib()]);
    drained();
}

/// The files in `directory`.
fn files_in(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect()
}

/// A highlighted file with line numbers is printed, in the kept page
/// setup's landscape, to a PostScript file of more pages than GtkSourceView
/// lays out at once, and the settings applied are kept privately.
fn printed() {
    forget_print_settings();
    let scratch = scratch();
    let output = scratch.path().join("out");
    std::fs::create_dir(&output).unwrap_or_else(|error| panic!("{}", said(&error)));
    keep_print_settings(&output);
    let window = window();
    let text = (1..=600).fold(String::new(), |mut text, line| {
        writeln!(text, "let line_{line} = {line};")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        text
    });
    let (page, _) = opened(&window, scratch.path(), "long.rs", text.as_bytes());
    page.page_settings().set_property("show-line-numbers", true);
    assert!(page.document().is_highlight_syntax());
    let dialog = print_dialog_of(&window, &page);
    print_with(&dialog);
    until("the settings kept", || {
        kept_privately("print-settings") && kept_privately("page-setup")
    });
    let written = files_in(&output);
    assert_eq!(written.len(), 1, "{written:?}");
    let postscript = std::fs::read(&written[0]).unwrap_or_else(|error| panic!("{}", said(&error)));
    let postscript = String::from_utf8_lossy(&postscript);
    assert!(postscript.starts_with("%!PS"), "not PostScript");
    let pages: u32 = postscript
        .lines()
        .find_map(|line| line.strip_prefix("%%Pages: "))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or_else(|| panic!("the PostScript counts no pages"));
    assert!(pages > 3, "600 lines printed on {pages} page(s)");
    let kept = application::data_directory();
    let settings = std::fs::read_to_string(kept.join("print-settings"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(settings.contains(PRINT_TO_FILE), "{settings}");
    let setup = gtk::PageSetup::from_file(kept.join("page-setup"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(setup.orientation(), gtk::PageOrientation::Landscape);
    assert!(
        window.visible_dialog().is_none(),
        "a printed document alerted"
    );
    window.destroy();
    forget_print_settings();
}

/// A print cancelled in its dialog writes nothing and says nothing.
fn print_cancelled() {
    forget_print_settings();
    let output = scratch();
    keep_print_settings(output.path());
    let window = window();
    let page = page(&window);
    page.document().insert_at_cursor("never printed\n");
    let dialog = print_dialog_of(&window, &page);
    dialog.close();
    until("the dialog closed", || print_dialog(&window).is_none());
    assert!(
        window.visible_dialog().is_none(),
        "a cancelled print alerted"
    );
    assert_eq!(files_in(output.path()), Vec::<PathBuf>::new());
    assert!(
        !kept_privately("print-settings") && !kept_privately("page-setup"),
        "a cancelled print kept its settings"
    );
    page.document().set_modified(false);
    window.destroy();
    forget_print_settings();
}

/// A draft printed into a folder that is not there fails, and the window
/// says so, with GTK's reason, as the journal does as a warning.
fn print_failed() {
    forget_print_settings();
    let scratch = scratch();
    keep_print_settings(&scratch.path().join("missing"));
    let window = window();
    let page = page(&window);
    page.document().insert_at_cursor("100% lost\n");
    let dialog = print_dialog_of(&window, &page);
    print_with(&dialog);
    let body = alert_body(&window, messages::PRINT_FAILED);
    let target = scratch.path().join("missing").join("printed.ps");
    assert!(
        body.contains(target.to_string_lossy().as_ref()),
        "the print's failure is not said by its cause: {body}"
    );
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_PRINTED));
    assert_eq!(failure.priority, Priority::Warning);
    assert!(
        failure.text.contains(": the print failed"),
        "{}",
        failure.text
    );
    assert!(!scratch.path().join("missing").exists());
    page.document().set_modified(false);
    window.destroy();
    forget_print_settings();
}

/// A remote document is printed, but where the settings cannot be kept --
/// a file stands where their folder would be made -- the window says so,
/// translated, headed as settings not kept over that it was printed and
/// why: no heading says it was not printed. The journal holds it as a
/// warning.
fn print_unkept() {
    forget_print_settings();
    let output = scratch();
    keep_print_settings(output.path());
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.insert_at_cursor("remote text\n");
    document.source().set_location(Some(&gio::File::for_uri(
        "sftp://ann@example.org/home/ann/remote.txt",
    )));
    let dialog = print_dialog_of(&window, &page);
    // The settings were read; their folder becomes a file.
    forget_print_settings();
    std::fs::write(application::data_directory(), "in the way")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    print_with(&dialog);
    let body = alert_body(&window, atomos_text_editor::print::PRINT_SETTINGS_NOT_KEPT);
    let unkept = messages::filled(atomos_text_editor::print::PRINT_SETTINGS_UNKEPT, &[""]);
    assert!(
        body.starts_with(&unkept) && body.contains("(os error"),
        "the settings' failure is not said as printed, by its cause: {body}"
    );
    let failure = journal::awaited(Sought::Message(&TEXT_EDITOR_DOCUMENT_NOT_PRINTED));
    assert_eq!(failure.priority, Priority::Warning);
    assert!(
        failure
            .text
            .contains(": the print settings could not be kept"),
        "{}",
        failure.text
    );
    assert_eq!(
        files_in(output.path()).len(),
        1,
        "the document was not printed"
    );
    document.set_modified(false);
    window.destroy();
    forget_print_settings();
}
