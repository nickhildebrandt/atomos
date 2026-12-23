// SPDX-License-Identifier: GPL-3.0-or-later

//! The history pane: its rows, newest first, which insert their answer and
//! copy it or the whole calculation; its search and its empty pages; its
//! toggle and F9; where it sits at each width and what the settings keep
//! of it; the tape it restores and clears; its pictures and its tree.

use std::path::Path;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::history;
use atomos_calculator::history_entry::HistoryEntry;
use atomos_calculator::history_item::HistoryItem;
use atomos_calculator::history_view::HistoryView;
use atomos_calculator::session::Session;
use atomos_calculator::settings::{View, keys as setting};
use atomos_calculator::window::Window;
use atomos_calculator_model::history::{Calculation, LIMIT, SCREENFUL};
use atomos_calculator_model::workspace::worksheet::{KeptWindow, Worksheet};
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::layout::PANE_MINIMUM_WIDTH;
use atomos_desktop_kit::program;
use atomos_desktop_kit::utility_pane::{Presentation, UtilityPane};
use atomos_desktop_testkit::{accessibility, layout, picture, translations};
use gtk::gdk::{Key, ModifierType};

use super::converter::clipboard_text;
use super::{drained, golden, key_pressed, on, part, registered, said, solved, window};

/// A width at which the pane sits beside the keys.
const WIDE: (i32, i32) = (1100, 700);

/// The narrowest width at which the pane sits beside the keys, one above
/// the two-column width.
const BESIDE: (i32, i32) = (721, 616);

/// A width below the two-column width and above the narrow one, at which
/// the pane overlays the keys.
const TWO_COLUMN: (i32, i32) = (660, 616);

/// The narrow width, at which the pane is a bottom sheet.
const NARROW: (i32, i32) = (600, 616);

/// A window of the Calculator in a view, laid out at a size.
fn sized(view: View, (width, height): (i32, i32)) -> Window {
    let window = window(view);
    resized(&window, (width, height));
    window
}

/// Lays a window out at a size: nothing drawn beyond it, nothing warned of.
fn resized(window: &Window, (width, height): (i32, i32)) {
    assert_eq!(
        layout::fits(window, width, height),
        Vec::<String>::new(),
        "{width} by {height}"
    );
}

/// Solves an equation typed into the display.
fn solve(window: &Window, text: &str) {
    let equation = on(window).equation();
    equation.clear();
    equation.insert(text);
    equation.solve();
    solved(&equation);
}

/// The history's utility pane, the kit's.
fn history_pane(window: &Window) -> UtilityPane {
    part(window, "history_pane")
}

/// The pane's list.
fn list(window: &Window) -> gtk::ListView {
    part(&on(window).history_view(), "list")
}

/// The rows the pane shows, top first, once drawn.
fn shown_rows(window: &Window) -> Vec<HistoryEntry> {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut found = Vec::new();
    let mut child = list(window).first_child();
    while let Some(row) = child {
        child = row.next_sibling();
        if let Some(entry) = row.first_child().and_downcast::<HistoryEntry>() {
            found.push(entry);
        }
    }
    found
}

/// The text of a label of a row.
fn label(entry: &HistoryEntry, identifier: &str) -> gtk::Label {
    part(entry, identifier)
}

/// The page the pane shows.
fn shown_page(window: &Window) -> String {
    part::<adw::ViewStack>(&on(window).history_view(), "pages")
        .visible_child_name()
        .map_or_else(String::new, String::from)
}

/// Uses the row at `position` of the pane's list, as a click or Enter
/// does.
pub(crate) fn activated(window: &Window, position: u32) {
    list(window).emit_by_name::<()>("activate", &[&position]);
    drained();
}

/// Gives a row the focus, as Tab or a click does.
fn focus_row(entry: &HistoryEntry) {
    let row = entry.parent().unwrap_or_else(|| panic!("a row in no list"));
    assert!(row.grab_focus(), "the row takes the focus");
    drained();
}

/// The context menu a row shows, where it shows one: the kit's, which the
/// row holds, as the kit finds it (`atomos_desktop_kit::menu::shown`).
fn open_menu(entry: &HistoryEntry) -> Option<gtk::PopoverMenu> {
    atomos_desktop_kit::menu::shown(entry.upcast_ref::<gtk::Box>())
}

/// Closes a row's open menu.
fn close_menu(entry: &HistoryEntry) {
    let menu = open_menu(entry).unwrap_or_else(|| panic!("no menu open"));
    menu.popdown();
    drained();
}

/// A solve adds its row at the top of the pane: the answer the title, in
/// tabular figures, over the equation, dimmed; the whole calculation its
/// tooltip, read left to right.
pub(crate) fn rows_shown() {
    let window = sized(View::Basic, WIDE);
    solve(&window, "1+1");
    solve(&window, "2+3");
    let rows = shown_rows(&window);
    assert_eq!(rows.len(), 2);
    let answer = label(&rows[0], "answer_label");
    let equation = label(&rows[0], "equation_label");
    assert_eq!(
        (answer.label().as_str(), equation.label().as_str()),
        ("5", "2+3")
    );
    assert!(answer.has_css_class("numeric"));
    assert!(equation.has_css_class("dimmed"));
    assert_eq!(rows[0].tooltip_text().as_deref(), Some("\u{200e}2+3 = 5"));
    assert_eq!(label(&rows[1], "answer_label").label(), "2");
    assert_eq!(rows[0].direction(), gtk::TextDirection::Ltr);
    assert_eq!(shown_page(&window), history::LIST);
    window.destroy();
}

/// A row inserts its answer at the display's cursor, by the list's
/// activation (a click, Enter) or Space, and gives the display the focus;
/// the Menu key and Shift+F10 open its menu, and other keys go on.
pub(crate) fn used() {
    let window = sized(View::Basic, WIDE);
    let equation = on(&window).equation();
    solve(&window, "6\u{d7}7");
    equation.clear();
    equation.insert("1+");
    activated(&window, 0);
    assert_eq!(equation.display(), "1+42");
    assert!(on(&window).display().has_focus() || on(&window).display().focus_child().is_some());
    activated(&window, 7);
    assert_eq!(equation.display(), "1+42", "no row there, nothing inserted");
    let list = list(&window);
    assert!(
        !key_pressed(&list, Key::space, ModifierType::empty()),
        "Space without a row's focus is the list's own"
    );
    let row = shown_rows(&window).remove(0);
    focus_row(&row);
    assert!(key_pressed(&list, Key::space, ModifierType::empty()));
    assert_eq!(equation.display(), "1+4242");
    focus_row(&row);
    assert!(!key_pressed(&list, Key::a, ModifierType::empty()));
    assert!(!key_pressed(&list, Key::F10, ModifierType::empty()));
    assert!(key_pressed(&list, Key::Menu, ModifierType::empty()));
    close_menu(&row);
    assert!(key_pressed(&list, Key::F10, ModifierType::SHIFT_MASK));
    assert!(open_menu(&row).is_some());
    close_menu(&row);
    window.destroy();
}

/// A row's menu copies its answer, Copy Result, or the whole calculation,
/// Copy Calculation, each with an access key; a secondary click and a long
/// press open it; Ctrl+C on a row with the focus copies its answer, and
/// in the display the display's text.
pub(crate) fn copied() {
    let window = sized(View::Basic, WIDE);
    solve(&window, "6\u{d7}7");
    let row = shown_rows(&window).remove(0);
    WidgetExt::activate_action(&row, "row.copy-result", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(clipboard_text(), "42");
    WidgetExt::activate_action(&row, "row.copy-calculation", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(clipboard_text(), "6\u{d7}7 = 42");
    let gestures: Vec<gtk::EventController> = row
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|controller| controller.downcast::<gtk::EventController>().ok())
        .collect();
    let secondary = gestures
        .iter()
        .find_map(|gesture| gesture.downcast_ref::<gtk::GestureClick>())
        .unwrap_or_else(|| panic!("no secondary click"));
    assert_eq!(secondary.button(), gtk::gdk::BUTTON_SECONDARY);
    secondary.emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &4.0_f64]);
    drained();
    let menu = open_menu(&row).unwrap_or_else(|| panic!("no menu on a secondary click"));
    let model = menu.menu_model().unwrap_or_else(|| panic!("no menu model"));
    assert_eq!(model.n_items(), 1, "one group");
    let group = model
        .item_link(0, gio::MENU_LINK_SECTION)
        .unwrap_or_else(|| panic!("no group"));
    let attribute = |index: i32, name: &str| {
        group
            .item_attribute_value(index, name, None)
            .and_then(|value| value.get::<String>())
            .unwrap_or_default()
    };
    let items: Vec<(String, String)> = (0..group.n_items())
        .map(|index| {
            (
                attribute(index, gio::MENU_ATTRIBUTE_LABEL),
                attribute(index, gio::MENU_ATTRIBUTE_ACTION),
            )
        })
        .collect();
    assert_eq!(
        items,
        [
            ("Copy _Result".to_owned(), "row.copy-result".to_owned()),
            (
                "Copy _Calculation".to_owned(),
                "row.copy-calculation".to_owned()
            ),
        ]
    );
    close_menu(&row);
    let long = gestures
        .iter()
        .find_map(|gesture| gesture.downcast_ref::<gtk::GestureLongPress>())
        .unwrap_or_else(|| panic!("no long press"));
    long.emit_by_name::<()>("pressed", &[&4.0_f64, &4.0_f64]);
    drained();
    assert!(open_menu(&row).is_some(), "no menu on a long press");
    close_menu(&row);
    let alone = HistoryEntry::default();
    WidgetExt::activate_action(&alone, "row.copy-result", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        clipboard_text(),
        "6\u{d7}7 = 42",
        "a row without an item copies nothing"
    );
    on(&window).equation().set_text("12");
    focus_row(&row);
    WidgetExt::activate_action(&window, "win.copy", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(clipboard_text(), "42", "Ctrl+C on a row copies its answer");
    on(&window).focus_display();
    WidgetExt::activate_action(&window, "win.copy", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        clipboard_text(),
        "12",
        "Ctrl+C in the display copies the display"
    );
    GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
    on(&window).equation().set_text("7");
    WidgetExt::activate_action(&window, "win.copy", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        clipboard_text(),
        "7",
        "without a focus Ctrl+C copies the display"
    );
    window.destroy();
}

/// The search keeps what holds its query, in the equation or the answer,
/// whatever the case; one that keeps nothing says No Results; typing in
/// the pane starts it, and it shows by itself beyond a screenful.
pub(crate) fn searched() {
    let window = sized(View::Basic, WIDE);
    for text in ["1+1", "sqrt(16)", "6\u{d7}7"] {
        solve(&window, text);
    }
    let view = on(&window).history_view();
    let bar: gtk::SearchBar = part(&view, "search_bar");
    let entry: gtk::SearchEntry = part(&view, "search_entry");
    assert_eq!(
        bar.key_capture_widget().as_ref(),
        Some(view.upcast_ref::<gtk::Widget>())
    );
    assert!(!bar.is_search_mode(), "three rows are no screenful");
    entry.set_text("SQRT");
    drained();
    assert_eq!(on(&window).history().query(), "SQRT");
    let shown: Vec<String> = shown_rows(&window)
        .iter()
        .map(|row| label(row, "answer_label").label().to_string())
        .collect();
    assert_eq!(shown, ["4"]);
    entry.set_text("4");
    drained();
    assert_eq!(shown_rows(&window).len(), 2, "42 and 4");
    entry.set_text("zzz");
    drained();
    assert_eq!(shown_page(&window), history::NO_RESULTS);
    let none: EmptyState = part(&view, "no_results");
    assert_eq!(
        (none.kind(), none.title(), none.compact()),
        (Kind::NoResults, String::from("No Results"), true)
    );
    assert!(none.is_drawable(), "the search's no results is shown");
    on(&window).history().rewrite(&on(&window).equation());
    assert_eq!(shown_page(&window), history::NO_RESULTS);
    entry.set_text("");
    drained();
    assert_eq!(shown_page(&window), history::LIST);
    for n in 0..SCREENFUL {
        on(&window).history().add(&HistoryItem::saved(
            &format!("{n}\u{d7}2"),
            &(n * 2).to_string(),
        ));
    }
    drained();
    assert!(on(&window).history().searchable());
    assert!(bar.is_search_mode(), "beyond a screenful the search shows");
    window.destroy();
}

/// A new window without a tape says there is no history, with the first
/// thing to do: the kit's empty state, small as the pane is, and without a
/// button, for solving adds to the history.
pub(crate) fn empty() {
    let window = sized(View::Basic, WIDE);
    assert!(on(&window).history().is_empty());
    assert_eq!(shown_page(&window), history::EMPTY);
    let state: EmptyState = part(&on(&window).history_view(), "empty_state");
    assert_eq!(
        (
            state.kind(),
            state.icon_name(),
            state.title(),
            state.description(),
            state.label(),
            state.action_name(),
            state.compact()
        ),
        (
            Kind::Empty,
            String::from("document-open-recent-symbolic"),
            String::from("No History"),
            String::from("Solved calculations appear here"),
            String::new(),
            None,
            true
        )
    );
    assert!(state.is_drawable(), "the empty history is shown");
    window.destroy();
}

/// The header's toggle and F9 show and hide the pane; beside the keys, the
/// choice is kept.
pub(crate) fn toggled() {
    let window = sized(View::Basic, WIDE);
    let pane = history_pane(&window);
    let settings = window.settings();
    assert_eq!(pane.presentation(), Presentation::Beside);
    assert!(pane.open(), "open by default beside the keys");
    let toggle: gtk::ToggleButton = part(&window, "history_button");
    assert!(toggle.is_active());
    assert_eq!(registered().accels_for_action("win.show-history"), ["F9"]);
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(!pane.open());
    assert!(!toggle.is_active());
    assert!(!settings.boolean(setting::SHOW_HISTORY), "hidden is kept");
    toggle.emit_clicked();
    drained();
    assert!(pane.open());
    assert!(settings.boolean(setting::SHOW_HISTORY), "shown is kept");
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.close();
    drained();
    let next = Window::new(&registered(), &settings, &Session::detached());
    resized(&next, WIDE);
    assert!(!history_pane(&next).open(), "a new window keeps it hidden");
    next.destroy();
    settings.reset(setting::SHOW_HISTORY);
}

/// Above the two-column width the pane sits beside the keys and fits, its
/// history no wider than the pane's narrowest width;
/// below it, it overlays the keys, and from the narrow width down it is a
/// bottom sheet (the rulebook, R23.7): in both it starts hidden and closes
/// once a row is used, and neither the width nor a toggle there writes the
/// setting.
pub(crate) fn narrow() {
    let window = sized(View::Basic, WIDE);
    let pane = history_pane(&window);
    let settings = window.settings();
    solve(&window, "2+2");
    resized(&window, BESIDE);
    assert_eq!(pane.presentation(), Presentation::Beside);
    assert!(pane.open(), "beside the keys at its narrowest");
    // The history asks for no more than the pane's narrowest width, which
    // would scroll it sideways (R23.7: 280 to 360 sp beside the content).
    let stack = pane
        .pane()
        .unwrap_or_else(|| panic!("the history pane holds no history"));
    let (minimum, ..) = stack.measure(gtk::Orientation::Horizontal, -1);
    assert!(f64::from(minimum) <= PANE_MINIMUM_WIDTH, "{minimum}");
    for (size, presentation) in [
        (TWO_COLUMN, Presentation::Overlay),
        (NARROW, Presentation::Sheet),
    ] {
        resized(&window, size);
        assert_eq!(pane.presentation(), presentation, "{size:?}");
        assert!(!pane.open(), "{size:?}: hidden over the keys");
        assert!(
            settings.boolean(setting::SHOW_HISTORY),
            "{size:?}: the width writes nothing"
        );
        WidgetExt::activate_action(&window, "win.show-history", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert!(pane.open(), "{size:?}: F9 shows it over the keys");
        settings
            .set_boolean(setting::SHOW_HISTORY, false)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        WidgetExt::activate_action(&window, "win.show-history", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        WidgetExt::activate_action(&window, "win.show-history", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert!(pane.open());
        assert!(
            !settings.boolean(setting::SHOW_HISTORY),
            "{size:?}: a toggle over the keys writes nothing"
        );
        on(&window).equation().clear();
        activated(&window, 0);
        assert_eq!(on(&window).equation().display(), "4");
        assert!(!pane.open(), "{size:?}: a used row closes the pane");
        settings.reset(setting::SHOW_HISTORY);
    }
    resized(&window, WIDE);
    assert_eq!(pane.presentation(), Presentation::Beside);
    assert!(pane.open(), "beside the keys again, shown again");
    activated(&window, 0);
    assert!(pane.open(), "beside the keys, a used row stays");
    window.destroy();
}

/// Clear History empties the pane and the worksheet's calculations; a tab
/// opened on a worksheet shows its calculations, newest first, and more
/// than the cap are cut to the newest.
pub(crate) fn restored_and_cleared() {
    let window = sized(View::Basic, WIDE);
    let tape: Vec<(String, String)> = (0..LIMIT + 5)
        .map(|n| (format!("{n}+0"), n.to_string()))
        .collect();
    let next = with_tape(&tape);
    resized(&next, WIDE);
    let history = on(&next).history();
    assert_eq!(history.len(), LIMIT);
    assert_eq!(
        history.get(0),
        Some(Calculation::new(
            format!("{}+0", LIMIT + 4),
            (LIMIT + 4).to_string()
        ))
    );
    assert_eq!(
        label(&shown_rows(&next)[0], "answer_label").label(),
        (LIMIT + 4).to_string()
    );
    history.add(&HistoryItem::saved("new", "1"));
    assert_eq!(history.len(), LIMIT, "the oldest goes past the cap");
    assert_eq!(
        history.found().n_items(),
        u32::try_from(LIMIT).unwrap_or(u32::MAX),
        "and its row"
    );
    let saved = on(&next).worksheet().calculations;
    next.destroy();
    assert_eq!(saved.len(), LIMIT);
    assert_eq!(
        saved.last().cloned(),
        Some(Calculation::new("new", "1")),
        "the worksheet is oldest first"
    );
    assert_eq!(saved[0], Calculation::new(&tape[6].0, &tape[6].1));
    WidgetExt::activate_action(&window, "win.clear", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(on(&window).history().is_empty());
    assert_eq!(shown_page(&window), history::EMPTY);
    assert_eq!(on(&window).worksheet().calculations.len(), 0);
    window.destroy();
}

/// A pane in no window inserts nothing and has no row with the focus.
pub(crate) fn alone() {
    let view: HistoryView = glib::Object::new();
    let history = history::History::default();
    history.add(&HistoryItem::saved("1+1", "2"));
    view.attach(&history);
    let list: gtk::ListView = part(&view, "list");
    list.emit_by_name::<()>("activate", &[&0_u32]);
    assert!(view.focused().is_none());
    assert_eq!(history.len(), 1);
}

/// The pane beside the keys, with three calculations: its picture and its
/// tree; at the smallest size, the pane is a bottom sheet over the keys
/// that fits, and its picture.
pub(crate) fn pictures() {
    let window = sized(View::Basic, WIDE);
    for text in ["1+1", "6\u{d7}7", "2^10"] {
        solve(&window, text);
    }
    on(&window).focus_display();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("history", "wide.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let view = on(&window).history_view();
    accessibility::compare(&accessibility::tree(&view), &golden("history", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    resized(&window, (360, 294));
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    resized(&window, (360, 294));
    assert_eq!(history_pane(&window).presentation(), Presentation::Sheet);
    assert!(history_pane(&window).open());
    assert_eq!((window.width(), window.height()), (360, 294));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("history", "narrowest.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    window.destroy();
}

/// Sets the look `look` up -- the dark style, the high contrast style or
/// the German translation -- and gives what sets it back.
fn looked(look: &str) -> Box<dyn FnOnce()> {
    match look {
        "dark" => {
            let styles = adw::StyleManager::default();
            styles.set_color_scheme(adw::ColorScheme::ForceDark);
            drained();
            assert!(styles.is_dark());
            Box::new(move || {
                styles.set_color_scheme(adw::ColorScheme::Default);
                drained();
            })
        }
        "high-contrast" => {
            // Without a portal, libadwaita reads the desktop's own setting.
            let desktop = gio::Settings::new("org.gnome.desktop.a11y.interface");
            desktop
                .set_boolean("high-contrast", true)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            drained();
            assert!(adw::StyleManager::default().is_high_contrast());
            Box::new(move || {
                desktop.reset("high-contrast");
                drained();
            })
        }
        _ => {
            let compiled = translations::compiled(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
                atomos_calculator::messages::DOMAIN,
                Path::new(env!("CARGO_TARGET_TMPDIR")),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            application::PROGRAM.translate_from(compiled.path());
            Box::new(move || {
                application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
                drop(compiled);
            })
        }
    }
}

/// `window` drawn, held to the golden `name` of `topic`.
fn drawn(window: &Window, topic: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, name))
        .unwrap_or_else(|error| panic!("{topic} {name}: {}", said(&error)));
}

/// Verifies: the brief of M22.184 ("goldens of both apps in light, dark
/// and high contrast, German") for the history pane, beside the keys and
/// as a bottom sheet. Technique: equivalence partitioning over the looks
/// and the two presentations. Oracle: the golden pictures of each, and
/// the pane's state: shown beside at the wide size, a shown sheet at the
/// narrow width.
pub(crate) fn looks() {
    for look in ["dark", "high-contrast", "german"] {
        let restore = looked(look);
        let topic = format!("history-{look}");
        let window = sized(View::Basic, WIDE);
        for text in ["1+1", "6\u{d7}7", "2^10"] {
            solve(&window, text);
        }
        on(&window).focus_display();
        let pane = history_pane(&window);
        assert_eq!(pane.presentation(), Presentation::Beside, "{look}");
        assert!(pane.open(), "{look}: shown beside the keys");
        drawn(&window, &topic, "beside.png");
        resized(&window, NARROW);
        WidgetExt::activate_action(&window, "win.show-history", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        resized(&window, NARROW);
        assert_eq!(pane.presentation(), Presentation::Sheet, "{look}");
        assert!(pane.open(), "{look}: the sheet shown");
        drawn(&window, &topic, "sheet.png");
        window.destroy();
        restore();
    }
}

/// A window of one tab whose worksheet holds the calculations of `tape`,
/// oldest first, drawn at the wide size.
fn with_tape(tape: &[(String, String)]) -> Window {
    let kept = KeptWindow {
        width: WIDE.0,
        height: WIDE.1,
        maximised: false,
        selected: 0,
        sheets: vec![Worksheet {
            calculations: tape
                .iter()
                .map(|(equation, answer)| Calculation::new(equation, answer))
                .collect(),
            ..Worksheet::default()
        }],
    };
    let window = Window::restored(
        &registered(),
        &super::fresh_settings(),
        &Session::detached(),
        &kept,
    );
    resized(&window, WIDE);
    window
}

/// The pane's search bar.
fn search_bar(window: &Window) -> gtk::SearchBar {
    part(&on(window).history_view(), "search_bar")
}

/// The pane's search entry.
fn search_entry(window: &Window) -> gtk::SearchEntry {
    part(&on(window).history_view(), "search_entry")
}

/// Whether the window's focus is in the display.
fn display_focused(window: &Window) -> bool {
    let display = on(window).display().upcast::<gtk::Widget>();
    GtkWindowExt::focus(window).is_some_and(|focus| {
        std::iter::successors(Some(focus), gtk::Widget::parent).any(|widget| widget == display)
    })
}

/// Adds calculations to a window's history, as many as a screenful.
fn screenful(window: &Window) {
    for n in 0..SCREENFUL {
        on(window)
            .history()
            .add(&HistoryItem::saved(&format!("{n}+0"), &n.to_string()));
    }
    drained();
}

/// The search bar showing by itself leaves the focus where it was: after
/// the ninth solve, and with a history of more than a screenful restored
/// as a window opens, the focus is in the display, and what is typed goes
/// there.
pub(crate) fn focus_kept() {
    let window = sized(View::Basic, WIDE);
    screenful(&window);
    on(&window).focus_display();
    drained();
    assert!(
        !search_bar(&window).is_search_mode(),
        "a screenful is not searched"
    );
    solve(&window, "6\u{d7}7");
    assert!(
        search_bar(&window).is_search_mode(),
        "the ninth solve shows the search"
    );
    assert!(
        display_focused(&window),
        "the ninth solve leaves the focus in the display"
    );
    let tape: Vec<(String, String)> = (0..=SCREENFUL)
        .map(|n| (format!("{n}+0"), n.to_string()))
        .collect();
    let next = with_tape(&tape);
    resized(&next, WIDE);
    assert!(
        search_bar(&next).is_search_mode(),
        "a long history restored is searched"
    );
    assert!(
        display_focused(&next),
        "a window opens with the focus in the display"
    );
    next.destroy();
    window.destroy();
}

/// Beyond a screenful the search bar stays: Escape in it clears the query
/// and leaves the bar and the focus; below a screenful the bar a search
/// showed goes with Escape, and Clear History hides a bar the history
/// showed.
pub(crate) fn escaped() {
    let window = sized(View::Basic, WIDE);
    solve(&window, "1+1");
    let bar = search_bar(&window);
    let entry = search_entry(&window);
    bar.set_search_mode(true);
    drained();
    entry.set_text("2");
    drained();
    entry.emit_by_name::<()>("stop-search", &[]);
    drained();
    assert!(
        !bar.is_search_mode(),
        "a short history's search goes with Escape"
    );
    assert_eq!(on(&window).history().query(), "");
    screenful(&window);
    assert!(bar.is_search_mode());
    entry.grab_focus();
    entry.set_text("4");
    drained();
    assert_eq!(on(&window).history().query(), "4");
    entry.emit_by_name::<()>("stop-search", &[]);
    drained();
    assert!(bar.is_search_mode(), "beyond a screenful the search stays");
    assert_eq!(on(&window).history().query(), "", "Escape clears the query");
    assert_eq!(shown_rows(&window).len(), SCREENFUL + 1);
    let focus = GtkWindowExt::focus(&window).unwrap_or_else(|| panic!("no focus"));
    assert!(focus.is_ancestor(&entry), "the focus stays in the search");
    WidgetExt::activate_action(&window, "win.clear", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(!bar.is_search_mode(), "an empty history is not searched");
    window.destroy();
}

/// The conversion view has no display to insert into: the pane hides, its
/// toggle leaves the header, F9 and a row's insertion do nothing, and
/// the setting is kept; the pane comes back with a view that has a
/// display.
pub(crate) fn hidden_while_converting() {
    let window = sized(View::Basic, WIDE);
    let pane = history_pane(&window);
    let toggle: gtk::ToggleButton = part(&window, "history_button");
    on(&window)
        .history()
        .add(&HistoryItem::saved("6\u{d7}7", "42"));
    assert!(!on(&window).equation().can_undo());
    window.set_view(View::Conversion);
    resized(&window, WIDE);
    assert_eq!(pane.presentation(), Presentation::Beside);
    assert!(!pane.available(), "no pane in the conversion view");
    assert!(!pane.open());
    assert!(!toggle.is_mapped(), "no toggle in the conversion view");
    assert!(!window.is_action_enabled("show-history"));
    let _ = WidgetExt::activate_action(&window, "win.show-history", None);
    let _ = WidgetExt::activate_action(&window, "win.insert-answer", Some(&"42".to_variant()));
    drained();
    assert!(!pane.open(), "F9 shows no pane");
    assert_eq!(on(&window).equation().display(), "", "nothing inserted");
    assert!(!on(&window).equation().can_undo(), "no step to undo");
    assert!(
        window.settings().boolean(setting::SHOW_HISTORY),
        "the setting is kept"
    );
    window.set_view(View::Scientific);
    resized(&window, WIDE);
    assert!(pane.open(), "back with a display");
    assert!(toggle.is_mapped());
    assert!(window.is_action_enabled("show-history"));
    activated(&window, 0);
    assert_eq!(on(&window).equation().display(), "42");
    window.destroy();
}

/// Copy, Paste, Undo and Redo while the search entry has the focus act on
/// the search, not on the display.
pub(crate) fn search_edited() {
    let window = sized(View::Basic, WIDE);
    screenful(&window);
    let equation = on(&window).equation();
    equation.set_text("12");
    equation.set_text("123");
    equation.undo();
    drained();
    assert!(
        equation.can_undo() && equation.can_redo(),
        "the display's Undo and Redo are enabled, and so take the keys"
    );
    let entry = search_entry(&window);
    assert!(entry.grab_focus());
    entry.set_text("3+0");
    entry.select_region(0, -1);
    drained();
    WidgetExt::activate_action(&window, "win.copy", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        clipboard_text(),
        "3+0",
        "Ctrl+C copies the search's selection"
    );
    window.clipboard().set_text("7");
    entry.set_text("");
    drained();
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    super::until("the search's paste", || entry.text() == "7");
    assert_eq!(
        on(&window).equation().display(),
        "12",
        "the display is left"
    );
    WidgetExt::activate_action(&window, "win.undo", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(entry.text(), "", "Ctrl+Z undoes the paste");
    assert_eq!(on(&window).equation().display(), "12");
    WidgetExt::activate_action(&window, "win.redo", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(entry.text(), "7", "Ctrl+Shift+Z redoes it");
    assert_eq!(on(&window).equation().display(), "12");
    window.destroy();
}

/// A pane hidden beside the keys stays hidden after the window narrows
/// and widens again, and the setting stays as written; shown again, the
/// width hides it and shows it again.
pub(crate) fn hidden_kept() {
    let window = sized(View::Basic, WIDE);
    let pane = history_pane(&window);
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(!pane.open());
    for size in [TWO_COLUMN, NARROW] {
        resized(&window, size);
        assert!(pane.presentation().over_content(), "{size:?}");
        assert!(!pane.open(), "{size:?}");
        resized(&window, WIDE);
        assert_eq!(pane.presentation(), Presentation::Beside);
        assert!(!pane.open(), "{size:?}: hidden beside the keys again");
        assert!(!window.settings().boolean(setting::SHOW_HISTORY));
    }
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for size in [TWO_COLUMN, NARROW] {
        resized(&window, size);
        assert!(
            !pane.open(),
            "{size:?}: a shown pane is hidden by the width"
        );
        resized(&window, WIDE);
        assert!(pane.open(), "{size:?}: and shown beside the keys again");
    }
    assert!(window.settings().boolean(setting::SHOW_HISTORY));
    window.destroy();
}

/// Tab reaches the toggle, the search entry and a row of the list.
pub(crate) fn keyboard_reached() {
    let window = sized(View::Basic, WIDE);
    for n in 0..=SCREENFUL {
        on(&window).history().add(&HistoryItem::saved(
            &format!("{n}+{n}"),
            &(n * 2).to_string(),
        ));
    }
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let toggle = part::<gtk::Widget>(&window, "history_button");
    let search = part::<gtk::Widget>(&on(&window).history_view(), "search_entry");
    let list = list(&window).upcast::<gtk::Widget>();
    let mut reached = [false; 3];
    for _ in 0..400 {
        if !window.child_focus(gtk::DirectionType::TabForward) {
            GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
            continue;
        }
        drained();
        let Some(focused) = gtk::prelude::GtkWindowExt::focus(&window) else {
            continue;
        };
        for widget in std::iter::successors(Some(focused), gtk::Widget::parent) {
            reached[0] |= widget == toggle;
            reached[1] |= widget == search;
            reached[2] |= widget.parent().as_ref() == Some(&list);
        }
        if reached.iter().all(|reached| *reached) {
            break;
        }
    }
    assert_eq!(reached, [true; 3], "the toggle, the search entry, a row");
    window.destroy();
}
