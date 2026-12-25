// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor held to the desktop's interaction patterns (the
//! rulebook, §23): every check of the test kit at once -- the primary menu,
//! the key table, the widths the templates rearrange at, the manual's page
//! and the window at the smallest size -- the help that opens the page, the
//! about dialog, and the window at the smallest size and wide, with one
//! document and with two and the search bar: the tab bar giving way to the
//! tab button below the narrow width, and New Tab and the properties'
//! toggle leaving the header below the compact width.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::help;
use atomos_desktop_kit::layout::{MINIMUM_HEIGHT, MINIMUM_WIDTH};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{conformance, layout, picture, warnings};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_HELP_NOT_SHOWN;
use atomos_text_editor::application::PROGRAM;
use atomos_text_editor::window::Window;

use super::{
    activate, descendants, drained, golden, of_type, page, registered, said, scratch, until, window,
};

/// The tests of the interaction patterns.
pub(super) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new("the_text_editor_keeps_every_interaction_pattern", conforms),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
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
    let window = window();
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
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

/// The languages in which a new document's window asks for more than 360
/// pixels, each with the width it asks: its page's info bars
/// (`data/ui/page.ui`, `info_stack`), whose buttons stand beside their
/// words and cannot shrink, the widest of them counted while none is
/// shown, as the stack is as wide as its widest page. Roadmap M22.436
/// mends them, and this list then is empty.
const TOO_WIDE: [(&str, u32); 39] = [
    ("be", 492),
    ("bg", 486),
    ("ca", 475),
    ("cs", 383),
    ("da", 377),
    ("de", 438),
    ("el", 457),
    ("eo", 399),
    ("es", 408),
    ("eu", 428),
    ("fa", 364),
    ("fr", 462),
    ("fur", 411),
    ("gl", 408),
    ("hu", 485),
    ("id", 394),
    ("it", 387),
    ("ka", 495),
    ("kk", 404),
    ("lt", 416),
    ("nb", 395),
    ("nl", 464),
    ("nn", 392),
    ("oc", 445),
    ("pl", 384),
    ("pt", 386),
    ("pt_BR", 464),
    ("ro", 414),
    ("ru", 439),
    ("sk", 377),
    ("sl", 374),
    ("sr", 457),
    ("sr@latin", 432),
    ("sv", 413),
    ("th", 496),
    ("tr", 423),
    ("ug", 421),
    ("uk", 483),
    ("vi", 399),
];

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language the Text Editor ships, a new
/// document shown, held by the test kit's `conformance::every_language`:
/// its exact departures, which a later step removes ([`TOO_WIDE`]).
fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("a new document", window)],
    );
    let departures: Vec<String> = TOO_WIDE
        .iter()
        .map(|(language, width)| {
            format!(
                "{language}, a new document: Adwaita-WARNING: AdwMultiLayoutView exceeds \
                 AtomosKitUtilityPane width: requested {width} px, 360 px available"
            )
        })
        .collect();
    assert_eq!(found, departures);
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
    assert_eq!(
        layout::fits(window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
        Vec::<String>::new(),
        "{topic}"
    );
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// Holds `window`, given 1280 by 800 pixels, to the golden
/// `<topic>/wide.png`.
fn wide(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, 1280, 800),
        Vec::<String>::new(),
        "{topic}"
    );
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "wide.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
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
        layout::fits(&window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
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
