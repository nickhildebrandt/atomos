// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor held to the desktop's interaction patterns (the
//! rulebook, §23): every check of the test kit at once -- the primary menu,
//! the key table, the widths the templates rearrange at, the manual's page
//! and the window at the smallest size -- the help that opens the page, the
//! about dialog, and the window at the smallest size and wide, with one
//! document and with two and the search bar: the tab bar giving way to the
//! tab button below the narrow width, and New Tab and the properties'
//! toggle leaving the header below the compact width; and the window at
//! the smallest size in every language it ships, a new document shown and
//! the info bar in each of its states, whose buttons stand below its words
//! where they do not fit beside them.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::{help, program};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{conformance, layout, picture, translations, warnings};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_HELP_NOT_SHOWN;
use atomos_layout::MINIMUM_SIZE;
use atomos_text_editor::application::PROGRAM;
use atomos_text_editor::open_popover::OpenPopover;
use atomos_text_editor::window::Window;

use super::pages::InfoBars;
use super::{
    activate, descendants, drained, golden, of_type, page, registered, said, scratch, until, window,
};

/// The tests of the interaction patterns.
pub(super) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new("the_text_editor_keeps_every_interaction_pattern", conforms),
        Test::new(
            "a_window_laid_out_at_each_width_frees_its_page_once_destroyed",
            pages_freed,
        ),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new(
            "the_info_bar_s_states_are_drawn_at_the_smallest_size_and_wide",
            info_bars_drawn,
        ),
        Test::new("a_manual_not_installed_is_said_in_the_window", help_said),
        Test::new(
            "another_window_than_the_text_editor_s_shows_no_preferences",
            preferences_elsewhere,
        ),
        Test::new(
            "the_about_dialog_names_the_text_editor_and_shows_its_icon",
            about,
        ),
        Test::new(
            "the_menu_holds_the_zoom_row_the_windows_and_the_workflow",
            menu,
        ),
        Test::new(
            "one_document_fits_the_smallest_size_and_is_drawn_wide",
            one_document,
        ),
        Test::new(
            "two_documents_and_the_search_bar_fit_the_smallest_size",
            two_documents,
        ),
        Test::new(
            "the_header_gives_up_new_tab_and_the_properties_below_the_compact_width",
            compact_header,
        ),
    ]
}

/// The Text Editor keeps every rule the test kit checks: its primary menu
/// (the zoom row, New Window and New Tab, its workflow, and the kit's
/// group), its key table, its breakpoints at the rulebook's widths, its
/// page of the manual, its desktop entry, and its window at 360 by 294.
/// Two departures. One of the tests' own making: the application of the
/// window tests runs apart, so that the program the shell tests launch is
/// the instance on the private bus -- a launcher's `Open` and
/// `ActivateAction` are asked of that one (`shell::served`). And one the
/// kit's properties check found (R6.6, roadmap M0.270): the page settings'
/// `show-map`, turned on and off again with a frame drawn after each, makes
/// GtkSourceView 5.16's map set an adjustment to a value that is not
/// finite, which GTK refuses with a critical; its cause and mend are
/// M0.270's.
fn conforms() {
    let application = registered();
    let (window, found) = conformance::violations(
        &PROGRAM,
        &application,
        &window,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    assert_eq!(
        found,
        [
            "the application runs apart: it registers no name on the bus, and no launcher \
             reaches it",
            "AtomosTextEditorPageSettings's show-map, changed and set back, made it warn: \
             Gtk-CRITICAL: gtk_adjustment_set_value: assertion 'isfinite (value)' failed",
        ]
    );
    page(&window).document().set_modified(false);
    window.destroy();
}

/// Verifies: R23.7. Technique: partition, by what the window shows: a new
/// document, and the info bar in each of its five states. Oracle:
/// specification. The window at 360 by 294 in every language the Text
/// Editor ships, held by the test kit: a new document by
/// `conformance::every_language`, and each state of the info bar shown in
/// turn by `conformance::every_language_in_states`, one window a language
/// with a page for each state raised -- not counted in a stack as wide as
/// its widest page, so that no bar can clip while another is shown. The
/// kit finds nothing too wide: a bar's buttons stand below its words, and
/// one above the other, where a language makes them too wide side by side.
fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("a new document", window)],
    );
    assert_eq!(found, Vec::<String>::new());
    let bars = InfoBars::new();
    let failed = |window: &Window| bars.failed(window);
    let encoding = |window: &Window| bars.encoding(window);
    let changed = |window: &Window| bars.changed(window);
    let restored_draft = |window: &Window| bars.restored_draft(window);
    let restored_file = |window: &Window| bars.restored_file(window);
    let states: [conformance::State<'_, Window>; 5] = [
        ("a file whose reading was denied", &failed),
        ("characters its encoding cannot read", &encoding),
        ("a file changed on disk", &changed),
        ("a draft restored", &restored_draft),
        ("changes of a file restored", &restored_file),
    ];
    let found = conformance::every_language_in_states(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &window,
        &states,
    );
    assert_eq!(found, Vec::<String>::new());
}

/// What shows one state of the info bar in a window.
type Shows = fn(&InfoBars, &Window);

/// The info bar's states as [`InfoBars`] shows them, each with its golden
/// name.
const STATES: [(&str, Shows); 5] = [
    ("failed", InfoBars::failed),
    ("encoding", InfoBars::encoding),
    ("changed", InfoBars::changed),
    ("restored-draft", InfoBars::restored_draft),
    ("restored-file", InfoBars::restored_file),
];

/// A window of its own that shows the info bar's `state`, which `shown`
/// shows, a denied read's message as `denied` says it, and a restored
/// draft's last change as `change` writes it.
fn state_shown(bars: &InfoBars, state: &str, shown: Shows, denied: &str, change: &str) -> Window {
    let window = window();
    shown(bars, &window);
    if state == "failed" {
        denied_said(&window, denied);
    }
    if matches!(state, "restored-draft" | "restored-file") {
        change_pictured(&window, change);
    }
    // Each document from its start, where a read puts the cursor: a read
    // with a conversion fallback leaves it at the text's end (roadmap
    // M22.454), and the view was drawn one line or none below the start
    // by the run.
    let page = page(&window);
    let document = page.document();
    document.place_cursor(&document.start_iter());
    page.view().jump_to_insert();
    drained();
    window
}

/// The message of a denied read as it is drawn: the program names the
/// file by its whole path (`messages::NOT_READ`), which lies in a folder
/// each run makes anew, so that the picture shows it by a path alike on
/// every machine.
const DENIED: &str = "\u{201c}/home/person/Notes/secret.txt\u{201d} could not be read: \
                      Permission denied (os error 13)";

/// A denied read's message as a German session says it: the German
/// catalogue's sentence (`messages::NOT_READ`) around the path [`DENIED`]
/// names and why the read was denied as glibc's German `strerror(EACCES)`
/// says it, with Rust's `(os error 13)` -- the run's locale is C, whose C
/// library says it in English, and a German picture holds no English.
/// Made while the German catalogue is bound.
fn denied_in_german() -> String {
    atomos_text_editor::messages::filled(
        atomos_text_editor::messages::NOT_READ,
        &[
            "/home/person/Notes/secret.txt",
            "Keine Berechtigung (os error 13)",
        ],
    )
}

/// A denied read's message that names a long path, alike on every machine.
const DENIED_LONG: &str = "\u{201c}/home/person/Documents/Correspondence/\
                           2026/Insurance and Contracts/Household/Renewals/\
                           Building and Contents/Policy Documents/secret.txt\u{201d} \
                           could not be read: Permission denied (os error 13)";

/// The instant the restored bars name as their draft's last change in the
/// pictures, 2026-12-28 12:00 UTC: the run writes the draft, and the bar
/// says its time in the zone the run is given, so that the picture shows
/// this one instant in its place, alike on every day and in every zone.
const PICTURED_CHANGE: i64 = 1_798_459_200;

/// [`PICTURED_CHANGE`] written as a person reads a moment
/// ([`super::MOMENT_AS_READ`]) in the run's locale, C.
fn pictured_change() -> String {
    glib::DateTime::from_unix_utc(PICTURED_CHANGE)
        .and_then(|at| at.format(super::MOMENT_AS_READ))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .to_string()
}

/// [`PICTURED_CHANGE`] as a person reads it ([`super::MOMENT_AS_READ`])
/// where the person's locale is German, glibc's `de_DE`, whose weekday and
/// month are "Montag" and "Dezember": the run's locale is C, which writes
/// them in English, and a German picture holds no English.
const PICTURED_CHANGE_GERMAN: &str = "Montag, 28 Dezember 2026, 12:00";

/// Says `pictured`, [`PICTURED_CHANGE`] written in the picture's language,
/// where `window`'s info bar names when its restored draft was last
/// changed.
fn change_pictured(window: &Window, pictured: &str) {
    let changed = page(window).document().draft_changed().map_or_else(
        || panic!("the restored draft has no last change"),
        atomos_text_editor::page::changed_at,
    );
    let label = of_type::<gtk::Label>(window)
        .into_iter()
        .find(|label| label.label().contains(&changed))
        .unwrap_or_else(|| panic!("the info bar does not name the draft's last change"));
    label.set_label(&label.label().replace(&changed, pictured));
}

/// Shows `message` where `window`'s info bar says why a read failed.
fn denied_said(window: &Window, message: &str) {
    let said = of_type::<gtk::Label>(window)
        .into_iter()
        .find(gtk::Label::is_selectable)
        .unwrap_or_else(|| panic!("the info bar does not say why the read failed"));
    assert!(
        said.label().ends_with(": Permission denied (os error 13)"),
        "{}",
        said.label()
    );
    said.set_label(message);
}

/// Verifies: R23.7. Technique: scenario, each state of the info bar.
/// Oracle: reference pictures, looked at one by one. Each state at 360 by
/// 294 and wide in English, and at 360 by 294 in German, whose words are
/// among the longest: narrow, its buttons stand below its words, and one
/// above the other where they do not fit side by side; wide, they stand
/// beside its words, at the bar's end -- and below them where the words
/// name a long path and do not fit beside them, as `AdwBanner` places its
/// button below a title too long to stand beside it (R5.5).
fn info_bars_drawn() {
    let bars = InfoBars::new();
    let change = pictured_change();
    for (state, shown) in STATES {
        let window = state_shown(&bars, state, shown, DENIED, &change);
        let narrow = drawn_at(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
        held(&narrow, "info-bar", &format!("{state}-narrowest.png"));
        held(
            &drawn_at(&window, 1280, 800),
            "info-bar",
            &format!("{state}-wide.png"),
        );
        if state == "failed" {
            denied_said(&window, DENIED_LONG);
            held(
                &drawn_at(&window, 1280, 800),
                "info-bar",
                "failed-long-path-wide.png",
            );
        }
        window.destroy();
    }
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_text_editor::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    PROGRAM.translate_from(compiled.path());
    let denied = denied_in_german();
    // Drawn first and held after the image's catalogues are bound again,
    // so that a failed picture leaves no later test in German; a failure
    // in the drawing has the harness bind them again.
    let german: Vec<(&str, (Vec<String>, gtk::gdk::Texture))> = STATES
        .into_iter()
        .map(|(state, shown)| {
            let window = state_shown(&bars, state, shown, &denied, PICTURED_CHANGE_GERMAN);
            let narrow = drawn_at(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
            window.destroy();
            (state, narrow)
        })
        .collect();
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    for (state, narrow) in &german {
        held(narrow, "info-bar", &format!("{state}-german.png"));
    }
}

/// Help where the manual is not installed says so in a toast of the
/// window, and in the journal as a warning.
fn help_said() {
    let window = window();
    let nowhere = scratch();
    glib::spawn_future_local(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        help::page(nowhere.path(), &PROGRAM),
    ));
    until("a toast saying the manual is not installed", || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains("The manual is not installed"))
    });
    let failure = journal::awaited(Sought::Message(&APP_HELP_NOT_SHOWN));
    assert_eq!(failure.priority, Priority::Warning);
    window.destroy();
}

/// The program's preferences are the Text Editor's window's: another
/// window of the application is shown none.
fn preferences_elsewhere() {
    let application = registered();
    let other = adw::ApplicationWindow::builder()
        .application(&application)
        .build();
    picture::presented(&other).unwrap_or_else(|error| panic!("{}", said(&error)));
    let show = PROGRAM
        .preferences
        .unwrap_or_else(|| panic!("the Text Editor has no preferences"));
    show(other.upcast_ref());
    drained();
    assert!(other.visible_dialog().is_none(), "preferences were shown");
    other.destroy();
}

/// The about dialog is the kit's, of the Text Editor: its name and icon,
/// found in the app's data, the upstream authors credited, and nothing
/// warned of while it is shown.
fn about() {
    let application = registered();
    let window = window();
    let _ = warnings::taken();
    application.activate_action("about", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(dialog.application_name(), "Text Editor");
    assert_eq!(dialog.application_icon(), PROGRAM.identifier.word());
    let theme = gtk::IconTheme::for_display(&WidgetExt::display(&window));
    assert!(
        theme.has_icon(PROGRAM.identifier.word()),
        "the app's icon is found"
    );
    assert_eq!(warnings::taken(), Vec::<String>::new());
    dialog.force_close();
    window.destroy();
}

/// The items of the window's primary menu, group by group, each its
/// action, or the name of the row drawn in its place.
fn menu_groups(window: &Window) -> Vec<Vec<String>> {
    let button = atomos_desktop_kit::menu::primary(window)
        .unwrap_or_else(|| panic!("the window has no primary menu"));
    let model = atomos_desktop_kit::menu::model(&button)
        .unwrap_or_else(|| panic!("the primary menu has no menu"));
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .map(|index| {
                    ["action", "custom"]
                        .iter()
                        .find_map(|attribute| {
                            group
                                .item_attribute_value(index, attribute, None)
                                .and_then(|value| value.get::<String>())
                        })
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect()
}

/// The primary menu is the rulebook's (R23.2) in the Text Editor's words:
/// the zoom row; New Window and New Tab; the workflow -- Save, Save As,
/// Discard Changes, Find/Replace, Print, Fullscreen; the actions apps
/// offer on the file shown (R23.17), none for a draft; and the kit's
/// group.
/// No style selector leads it, and Fullscreen is hidden in fullscreen,
/// where the header's own button leaves it.
fn menu() {
    let window = window();
    assert_eq!(
        menu_groups(&window),
        [
            vec!["zoom"],
            vec!["app.new-window", "session.new-draft"],
            vec![
                "page.save",
                "page.save-as",
                "page.discard-changes",
                "page.begin-search",
                "page.print",
                "win.fullscreen",
            ],
            vec![],
            vec!["app.preferences", "app.shortcuts", "app.help", "app.about"],
        ]
    );
    let zoom: Vec<String> = of_type::<gtk::MenuButton>(&window)
        .into_iter()
        .filter(gtk::MenuButton::is_primary)
        .filter_map(|button| button.popover())
        .flat_map(|popover| descendants(popover.upcast_ref()))
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .filter_map(|button| button.action_name())
        .map(String::from)
        .filter(|action| action.starts_with("page.zoom"))
        .collect();
    assert_eq!(
        zoom,
        ["page.zoom-out", "page.zoom-one", "page.zoom-in"],
        "the zoom row is drawn in the menu"
    );
    assert!(fullscreen_offered(&window));
    activate(&window, "win.fullscreen");
    until("fullscreen", || window.is_fullscreen());
    until("Fullscreen hidden", || !fullscreen_offered(&window));
    activate(&window, "win.unfullscreen");
    until("the window again", || !window.is_fullscreen());
    until("Fullscreen offered again", || fullscreen_offered(&window));
    page(&window).document().set_modified(false);
    window.destroy();
}

/// Whether the primary menu holds its Fullscreen item: GTK's menu leaves
/// out an item hidden while its action is disabled (`hidden-when`).
fn fullscreen_offered(window: &Window) -> bool {
    descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_().name() == "GtkModelButton")
        .any(|item| {
            item.property::<Option<String>>("text")
                .is_some_and(|text| text == "Fullscreen")
        })
}

/// Holds `window` to the smallest size (R23.7) -- drawn no larger, and
/// nothing warned of -- and its picture to the golden
/// `<topic>/narrowest.png`.
fn narrowest(window: &Window, topic: &str) {
    held(
        &drawn_at(window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        topic,
        "narrowest.png",
    );
}

/// Holds `window`, given 1280 by 800 pixels, to the golden
/// `<topic>/wide.png`.
fn wide(window: &Window, topic: &str) {
    held(&drawn_at(window, 1280, 800), topic, "wide.png");
}

/// `window` given `width` by `height` pixels: what breaks that size
/// ([`layout::fits`]), and its picture there.
fn drawn_at(window: &Window, width: i32, height: i32) -> (Vec<String>, gtk::gdk::Texture) {
    let found = layout::fits(window, width, height);
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    (found, drawn)
}

/// Holds what [`drawn_at`] gave: nothing breaks the size, and the picture
/// is the golden `<topic>/<file>`.
fn held((found, drawn): &(Vec<String>, gtk::gdk::Texture), topic: &str, file: &str) {
    assert_eq!(found, &Vec::<String>::new(), "{topic}/{file}");
    picture::compare(drawn, &golden(topic, file))
        .unwrap_or_else(|error| panic!("{topic}/{file}: {}", said(&error)));
}

/// Whether `widget` is shown where it stands: visible, and every widget
/// above it too.
fn shown(widget: &impl IsA<gtk::Widget>) -> bool {
    widget.is_visible() && widget.is_child_visible() && widget.is_mapped()
}

/// The tab bar and the tab button of `window`.
fn tab_controls(window: &Window) -> (adw::TabBar, adw::TabButton) {
    let bar = of_type::<adw::TabBar>(window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the window has no tab bar"));
    let button = of_type::<adw::TabButton>(window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the window has no tab button"));
    (bar, button)
}

/// One document: it fits 360 by 294 with nothing warned of, and is drawn
/// there and at 1280 by 800.
fn one_document() {
    let window = window();
    page(&window)
        .document()
        .insert_at_cursor("A first line\nand a second, longer than the window is wide\n");
    until("the page titled after its text", || {
        page(&window).title() != "New Document"
    });
    narrowest(&window, "one-document");
    wide(&window, "one-document");
    page(&window).document().set_modified(false);
    window.destroy();
}

/// Two documents and the search bar: at 360 by 294 the tab bar gives way
/// to the tab button, which counts the tabs; wide, the tab bar is back and
/// the button gone.
fn two_documents() {
    let window = window();
    activate(&window, "session.new-draft");
    assert_eq!(window.pages().len(), 2);
    let shown_page = page(&window);
    shown_page
        .document()
        .insert_at_cursor("needle in a haystack\n");
    // The cursor at the start: the text is a pixel taller than the view
    // above the search bar, and a cursor on the last line would scroll it
    // by that pixel whenever GTK next makes the cursor seen.
    let document = shown_page.document();
    document.place_cursor(&document.start_iter());
    activate(&shown_page, "page.begin-search");
    until("the search bar", || {
        descendants(shown_page.upcast_ref()).iter().any(|widget| {
            widget
                .css_classes()
                .iter()
                .any(|class| class == "searchbar")
                && widget.is_mapped()
        })
    });
    until("the page titled after its text", || {
        shown_page.title() != "New Document"
    });
    // The entry takes the focus once the bar is shown, which a slower run
    // draws after: the picture is of the focused entry.
    until("the search entry focused", || {
        GtkWindowExt::focus(&window).is_some_and(|focus| {
            focus.is::<gtk::Text>()
                && focus
                    .ancestor(atomos_text_editor::search_bar::SearchBar::static_type())
                    .is_some()
        })
    });
    narrowest(&window, "two-documents");
    let (bar, button) = tab_controls(&window);
    assert!(!shown(&bar), "the tab bar is shown below the narrow width");
    assert!(shown(&button), "no tab button below the narrow width");
    wide(&window, "two-documents");
    assert!(shown(&bar), "no tab bar wide");
    assert!(!shown(&button), "the tab button is shown wide");
    for document in window
        .pages()
        .iter()
        .map(atomos_text_editor::page::Page::document)
    {
        document.set_modified(false);
    }
    window.destroy();
}

/// Below the compact width the header holds Open as an icon, the title and
/// the menu: New Tab and the properties' toggle leave it, and both still
/// act, by the menu and by their keys.
fn compact_header() {
    let window = window();
    let tooltipped = |tooltip: &str| {
        of_type::<gtk::Button>(&window)
            .into_iter()
            .find(|button| button.tooltip_text().as_deref() == Some(tooltip))
            .unwrap_or_else(|| panic!("no button {tooltip}"))
    };
    let properties = of_type::<gtk::ToggleButton>(&window)
        .into_iter()
        .find(|button| button.tooltip_text().as_deref() == Some("Document Properties"))
        .unwrap_or_else(|| panic!("no properties' toggle"));
    assert_eq!(layout::fits(&window, 1280, 800), Vec::<String>::new());
    assert!(shown(&tooltipped("New Tab")) && shown(&properties));
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    assert!(!shown(&tooltipped("New Tab")), "New Tab is in the header");
    assert!(
        !shown(&properties),
        "the properties' toggle is in the header"
    );
    activate(&window, "win.toggle-properties");
    assert!(window.properties_utility_pane().open());
    activate(&window, "win.toggle-properties");
    assert!(!window.properties_utility_pane().open());
    activate(&window, "session.new-draft");
    assert_eq!(window.pages().len(), 2);
    for document in window
        .pages()
        .iter()
        .map(atomos_text_editor::page::Page::document)
    {
        document.set_modified(false);
    }
    window.destroy();
}

/// Verifies: R23.7. Technique: partition, by the layout the width
/// takes: compact and narrow (360), narrow (500), wide (800). Oracle: the
/// page's weak reference, empty once the window went; the open popover's
/// model and the folder pane's folder, where they outlive it. A window
/// laid out at each width, a folder open, then destroyed, frees its page
/// with it: the narrow layouts', where libadwaita keeps the tab view and
/// the window's bars after a window that moved it (roadmap M22.450), as
/// the wide one's; and what it keeps follows nothing.
fn pages_freed() {
    let folder = scratch();
    for width in [MINIMUM_SIZE.width, 500, 800] {
        let window = window();
        window.open_folder(&gio::File::for_path(folder.path()));
        window.set_default_size(width, MINIMUM_SIZE.height);
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        let page = page(&window).downgrade();
        let popover = of_type::<gtk::MenuButton>(&window)
            .into_iter()
            .find_map(|button| button.popover().and_downcast::<OpenPopover>())
            .unwrap_or_else(|| panic!("the window has no open popover"))
            .downgrade();
        let folder_pane = window.folder_pane().downgrade();
        window.destroy();
        drop(window);
        until(
            &format!("the page of the window {width} wide freed"),
            || page.upgrade().is_none(),
        );
        // What libadwaita keeps of the window follows nothing of the
        // session's and watches no folder.
        assert!(
            popover
                .upgrade()
                .is_none_or(|popover| popover.model().is_none()),
            "the open popover of the window {width} wide follows the session"
        );
        assert!(
            folder_pane
                .upgrade()
                .is_none_or(|pane| pane.folder().is_none()),
            "the folder pane of the window {width} wide keeps its folder"
        );
    }
}
