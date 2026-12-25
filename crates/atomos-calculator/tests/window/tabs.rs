// SPDX-License-Identifier: GPL-3.0-or-later

//! The tabs and the view picker: tabs opened, titled, closed, opened again
//! and moved to a new window, each a workspace; the picker and the keypad's
//! switch acting on the selected tab.

use adw::prelude::*;
use atomos_calculator::session::Session;
use atomos_calculator::settings::View;
use atomos_calculator::window::{self, Window};
use atomos_calculator_model::workspace::worksheet::{
    KeptWindow, LARGEST_SIDE, MOST_TABS, Worksheet,
};
use atomos_desktop_testkit::picture;
use gtk::gdk::{Key, ModifierType};

use super::{
    drained, fresh_settings, key_pressed, keyed, on, part, registered, said, toasted, window,
};

/// Activates one of the window's actions.
fn run_action(window: &Window, action: &str) {
    WidgetExt::activate_action(window, action, None)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The titles of a window's tabs, in their order.
fn titles(window: &Window) -> Vec<String> {
    let tab_view = window.tab_view();
    (0..tab_view.n_pages())
        .map(|position| tab_view.nth_page(position).title().to_string())
        .collect()
}

/// Ctrl+T opens a tab after the selected one, titled with the lowest free
/// number; Ctrl+W closes the selected tab, Shift+Ctrl+T opens it again with
/// its history, and closing the last tab closes the window.
pub(crate) fn opened_and_closed() {
    let window = window(View::Basic);
    assert_eq!(titles(&window), ["Worksheet 1"]);
    assert!(!part::<adw::TabBar>(&window, "tab_bar").property::<bool>("tabs-revealed"));
    run_action(&window, "win.new-tab");
    run_action(&window, "win.new-tab");
    assert_eq!(
        titles(&window),
        ["Worksheet 1", "Worksheet 2", "Worksheet 3"]
    );
    assert!(part::<adw::TabBar>(&window, "tab_bar").property::<bool>("tabs-revealed"));
    let tab_view = window.tab_view();
    tab_view.set_selected_page(&tab_view.nth_page(1));
    drained();
    keyed(&window, "1+1=");
    run_action(&window, "win.close-tab");
    assert_eq!(titles(&window), ["Worksheet 1", "Worksheet 3"]);
    run_action(&window, "win.new-tab");
    assert_eq!(
        titles(&window),
        ["Worksheet 1", "Worksheet 3", "Worksheet 2"],
        "the lowest free number"
    );
    run_action(&window, "win.reopen-tab");
    assert_eq!(on(&window).history().len(), 1, "the closed tab's history");
    run_action(&window, "win.reopen-tab");
    assert_eq!(window.sheets().len(), 4, "nothing more was closed");
    for _ in 0..4 {
        run_action(&window, "win.close-tab");
    }
    assert!(!window.is_visible(), "the last tab closed the window");
}

/// Move to New Window moves the selected tab into a window of its own; a
/// window's only tab cannot be moved.
pub(crate) fn moved() {
    let window = window(View::Basic);
    let application = GtkWindowExt::application(&window).unwrap_or_else(|| panic!("no app"));
    let open = application.windows().len();
    // Disabled, the action does nothing.
    let _ = WidgetExt::activate_action(&window, "win.move-tab-to-new-window", None);
    drained();
    assert_eq!(
        application.windows().len(),
        open,
        "one tab has nowhere to go"
    );
    run_action(&window, "win.new-tab");
    window.set_view(View::Programming);
    keyed(&window, "12");
    run_action(&window, "win.move-tab-to-new-window");
    let created = application
        .windows()
        .into_iter()
        .filter_map(|other| other.downcast::<Window>().ok())
        .find(|other| *other != window)
        .unwrap_or_else(|| panic!("no new window"));
    assert_eq!(window.sheets().len(), 1);
    assert_eq!(created.sheets().len(), 1);
    assert_eq!(created.view(), View::Programming);
    assert_eq!(on(&created).equation().display(), "12");
    assert_eq!(window.view(), View::Basic);
    // It opens at no width of its own, its natural one, at its content's
    // height there.
    drained();
    let (_, natural, _, _) = created.measure(gtk::Orientation::Vertical, created.width());
    assert!(created.width() > 0);
    assert_eq!(created.height(), natural, "the new window fits its content");
    created.destroy();
    window.destroy();
    drained();
}

/// The picker lists every view with what it is for; choosing one shows it
/// in the selected tab and gives the window its width, and selecting a tab
/// of another view shows that view without resizing the window. A tab's
/// icon is its view's.
pub(crate) fn picker() {
    let window = window(View::Basic);
    let button: gtk::MenuButton = part(&window, "view_button");
    assert_eq!(button.label().as_deref(), Some("Basic"));
    let list: gtk::ListBox = part(&window, "view_list");
    let rows: Vec<adw::ActionRow> = (0..)
        .map_while(|index| list.row_at_index(index))
        .filter_map(|row| row.downcast::<adw::ActionRow>().ok())
        .collect();
    let named: Vec<String> = rows.iter().map(|row| row.title().to_string()).collect();
    assert_eq!(
        named,
        [
            "Basic",
            "Scientific",
            "Programming",
            "Financial",
            "Conversion"
        ]
    );
    assert!(
        rows.iter()
            .all(|row| !row.subtitle().unwrap_or_default().is_empty())
    );
    button.popup();
    drained();
    WidgetExt::activate(&rows[1]);
    drained();
    assert_eq!(window.view(), View::Scientific);
    assert_eq!(on(&window).view(), View::Scientific);
    assert_eq!(button.label().as_deref(), Some("Scientific"));
    let wide = window.default_width();
    assert!(wide > 720, "a wide view opens wide: {wide}");
    let icon = |window: &Window| {
        window
            .tab_view()
            .selected_page()
            .and_then(|page| page.icon())
            .and_downcast::<gio::ThemedIcon>()
            .and_then(|icon| icon.names().first().map(ToString::to_string))
    };
    assert_eq!(
        icon(&window).as_deref(),
        Some(window::view_icon(View::Scientific))
    );
    run_action(&window, "win.new-tab");
    assert_eq!(window.view(), View::Basic, "a new tab's view");
    assert_eq!(
        window.default_width(),
        wide,
        "selecting a tab resizes nothing"
    );
    WidgetExt::activate_action(&window, "win.view", Some(&"conversion".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(on(&window).view(), View::Conversion);
    assert!(!ActionGroupExt::is_action_enabled(&window, "copy"));
    let tab_view = window.tab_view();
    tab_view.set_selected_page(&tab_view.nth_page(0));
    drained();
    assert_eq!(window.view(), View::Scientific);
    assert!(ActionGroupExt::is_action_enabled(&window, "copy"));
    window.destroy();
    drained();
}

/// The view picker open, as a person sees it: under the heading Calculate,
/// each view with its icon, its name and what it is for, the view shown
/// marked, and the Keypad switch below them; its picture is the golden
/// `picker/window.png`.
pub(crate) fn picker_drawn() {
    let window = window(View::Basic);
    let list: gtk::ListBox = part(&window, "view_list");
    let rows: Vec<adw::ActionRow> = (0..)
        .map_while(|index| list.row_at_index(index))
        .filter_map(|row| row.downcast::<adw::ActionRow>().ok())
        .collect();
    let described: Vec<(String, String)> = rows
        .iter()
        .map(|row| {
            (
                row.title().to_string(),
                row.subtitle().unwrap_or_default().to_string(),
            )
        })
        .collect();
    assert_eq!(
        described,
        [
            ("Basic", "Arithmetic and percentages"),
            (
                "Scientific",
                "Functions, powers, logarithms and complex numbers"
            ),
            ("Programming", "Bases, bitwise operations and word sizes"),
            ("Financial", "Interest, depreciation and payments"),
            ("Conversion", "Units of length, area, mass, time and more"),
        ]
        .map(|(title, subtitle)| (title.to_string(), subtitle.to_string()))
    );
    let heading: gtk::Label = part(&window, "view_heading");
    assert_eq!(heading.label(), "Calculate");
    let row: adw::SwitchRow = part(&window, "keypad_row");
    assert!(row.is_active(), "the keypad is shown");
    let popover: gtk::Popover = part(&window, "view_popover");
    // A popover that hides itself asks the compositor for a grab, which
    // needs an input event's serial; the headless display has none.
    popover.set_autohide(false);
    popover.popup();
    super::until("the picker shown", || popover.is_mapped());
    let drawn = picture::rendered(&popover).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &super::golden("picker", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    popover.popdown();
    window.destroy();
    drained();
}

/// Two tabs in a wide window, as a person sees them: the tab bar under the
/// header bar, Worksheet 1 in the Basic view holding 6x7's 42, and
/// Worksheet 2, opened and selected, in the Scientific view with a history
/// of its own, still empty; its picture is the golden `tabs/window.png`.
pub(crate) fn two_tabs_drawn() {
    let window = window(View::Basic);
    keyed(&window, "6\u{d7}7=");
    assert_eq!(on(&window).equation().display(), "42");
    run_action(&window, "win.new-tab");
    window.set_view(View::Scientific);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(titles(&window), ["Worksheet 1", "Worksheet 2"]);
    let tab_view = window.tab_view();
    assert_eq!(
        tab_view
            .selected_page()
            .map(|page| tab_view.page_position(&page)),
        Some(1),
        "the new tab is selected"
    );
    let sheets = window.sheets();
    assert_eq!(sheets[0].view(), View::Basic);
    assert_eq!(sheets[0].equation().display(), "42");
    assert_eq!(sheets[0].history().len(), 1);
    assert_eq!(sheets[1].view(), View::Scientific);
    assert_eq!(sheets[1].equation().display(), "");
    assert!(sheets[1].history().is_empty(), "a history of its own");
    let bar: adw::TabBar = part(&window, "tab_bar");
    assert!(bar.property::<bool>("tabs-revealed"));
    assert!(bar.is_visible(), "the window is wide enough for the bar");
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &super::golden("tabs", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    drained();
}

/// The keypad's switch and Ctrl+Alt+K show or hide the selected tab's
/// keys; without them, the display offers the on-screen keyboard. The
/// window's keys reach the selected tab: Shift its inverse functions.
pub(crate) fn keypad() {
    let window = window(View::Scientific);
    let keys: gtk::ScrolledWindow = part(&window, "keys");
    assert!(keys.is_visible());
    run_action(&window, "win.show-keypad");
    assert!(!on(&window).keypad());
    assert!(!keys.is_visible());
    assert!(on(&window).display().enable_osk());
    let row: adw::SwitchRow = part(&window, "keypad_row");
    assert!(!row.is_active());
    run_action(&window, "win.show-keypad");
    assert!(keys.is_visible());
    assert!(row.is_active());
    assert!(!on(&window).inverse());
    key_pressed(&window, Key::Shift_L, ModifierType::empty());
    assert!(on(&window).inverse());
    window.destroy();
    drained();
}

/// A tab's menu selects the tab it was opened on; a kept selection past
/// the tabs leaves the last opened selected; a window kept without a tab
/// has no tab selected, and Ctrl+W closes it.
pub(crate) fn menus_and_selections() {
    let window = window(View::Basic);
    run_action(&window, "win.new-tab");
    let tab_view = window.tab_view();
    let first = tab_view.nth_page(0);
    tab_view.emit_by_name::<()>("setup-menu", &[&Some(first.clone())]);
    assert_eq!(tab_view.selected_page(), Some(first));
    tab_view.emit_by_name::<()>("setup-menu", &[&None::<adw::TabPage>]);
    window.destroy();
    let kept = |selected, sheets| KeptWindow {
        width: 360,
        height: 616,
        maximised: false,
        selected,
        sheets,
    };
    let application = super::registered();
    let settings = super::fresh_settings();
    let past = Window::restored(
        &application,
        &settings,
        &Session::detached(),
        &kept(5, vec![Worksheet::default(), Worksheet::default()]),
    );
    let tab_view = past.tab_view();
    assert_eq!(
        tab_view
            .selected_page()
            .map(|page| tab_view.page_position(&page)),
        Some(1)
    );
    past.destroy();
    let bare = Window::restored(
        &application,
        &settings,
        &Session::detached(),
        &kept(0, Vec::new()),
    );
    picture::presented(&bare).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(bare.kept().is_none(), "a window without a tab is not kept");
    assert_eq!(bare.sheets().len(), 0);
    assert_eq!(bare.sheet(), None, "asked for its tab, it opens none");
    run_action(&bare, "win.close-tab");
    assert!(!bare.is_visible(), "Ctrl+W on its only tab closed it");
    drained();
}

/// The overview's button opens a tab, and closes the overview on it; the
/// last tab closed in the overview leaves the window open, with the
/// overview, where nothing but its button opens a tab anew.
pub(crate) fn overview() {
    let window = window(View::Basic);
    let overview: adw::TabOverview = part(&window, "tab_overview");
    overview.set_open(true);
    drained();
    let new_tab = super::descendants(overview.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::ButtonContent>().ok())
        .find(|content| content.icon_name() == "tab-new-symbolic")
        .and_then(|content| content.parent().and_downcast::<gtk::Button>())
        .unwrap_or_else(|| panic!("the overview has no new tab button"));
    new_tab.emit_clicked();
    drained();
    let tab_view = window.tab_view();
    assert_eq!(tab_view.n_pages(), 2);
    assert_eq!(
        tab_view
            .selected_page()
            .map(|page| tab_view.page_position(&page)),
        Some(1),
        "the new tab is selected"
    );
    // The overview closes on the tab it opened.
    overview.set_open(true);
    drained();
    tab_view.close_page(&tab_view.nth_page(0));
    tab_view.close_page(&tab_view.nth_page(0));
    drained();
    assert_eq!(tab_view.n_pages(), 0);
    assert!(window.is_visible(), "the window stays with its overview");
    // Without a tab, the actions and keys on a tab do nothing, and open
    // none.
    let answer = "1".to_variant();
    let scientific = "scientific".to_variant();
    for (action, parameter) in [
        ("win.copy", None),
        ("win.paste", None),
        ("win.undo", None),
        ("win.redo", None),
        ("win.clear", None),
        ("win.move-tab-to-new-window", None),
        ("win.insert-answer", Some(&answer)),
        ("win.view", Some(&scientific)),
    ] {
        // An action disabled while no tab is selected refuses itself.
        let _ = WidgetExt::activate_action(&window, action, parameter);
        drained();
    }
    key_pressed(&window, Key::_1, ModifierType::empty());
    window.enter(Some("2+2"));
    drained();
    assert_eq!(tab_view.n_pages(), 0, "nothing opened a tab");
    new_tab.emit_clicked();
    drained();
    assert_eq!(tab_view.n_pages(), 1);
    window.destroy();
    drained();
}

/// A window keeps the newest closed tabs to open again, as many as it
/// keeps, and lets the older go.
pub(crate) fn closed_kept() {
    let window = window(View::Basic);
    let closing = atomos_desktop_kit::tabs::MOST_CLOSED_TABS + 3;
    for _ in 0..closing {
        run_action(&window, "win.new-tab");
    }
    for _ in 0..closing {
        run_action(&window, "win.close-tab");
    }
    assert_eq!(window.sheets().len(), 1);
    for _ in 0..closing {
        run_action(&window, "win.reopen-tab");
    }
    assert_eq!(
        window.sheets().len(),
        1 + atomos_desktop_kit::tabs::MOST_CLOSED_TABS,
        "the oldest closed were let go"
    );
    window.destroy();
    drained();
}

/// A shown window of the application, of one new tab, in `session`.
fn shown_in(session: &Session) -> Window {
    let window = Window::added(&registered(), &fresh_settings(), session)
        .unwrap_or_else(|| panic!("no room for a window"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    window
}

/// Whether a window's overview offers a new tab.
fn offers_new_tab(window: &Window) -> bool {
    part::<adw::TabOverview>(window, "tab_overview").enables_new_tab()
}

/// The windows of a session hold at most as many tabs as its file keeps:
/// past them a new tab, a new window and a closed tab opened again are not
/// opened, the window says why and no overview offers a new tab, until a
/// tab closes. A kept window's size is held to the file's bounds.
pub(crate) fn capped() {
    let session = Session::detached();
    let first = shown_in(&session);
    let second = shown_in(&session);
    let third = shown_in(&session);
    run_action(&third, "win.new-tab");
    for _ in 4..MOST_TABS {
        first.open_tab(&Worksheet::default());
    }
    drained();
    let tabs =
        |windows: &[&Window]| -> usize { windows.iter().map(|window| window.sheets().len()).sum() };
    let all = [&first, &second, &third];
    assert_eq!(tabs(&all), MOST_TABS);
    assert!(!all.iter().any(|window| offers_new_tab(window)));
    let overview: adw::TabOverview = part(&second, "tab_overview");
    overview.set_open(true);
    drained();
    assert!(
        !overview.enables_new_tab(),
        "an overview opened offers none"
    );
    overview.set_open(false);
    drained();
    run_action(&second, "win.new-tab");
    assert_eq!(second.sheets().len(), 1, "no tab past the bound");
    toasted(&second, "at most 256 tabs");
    assert!(
        Window::added(&registered(), &fresh_settings(), &session).is_none(),
        "no window past the bound"
    );
    toasted(&first, "at most 256 tabs");
    run_action(&third, "win.close-tab");
    assert!(
        all.iter().all(|window| offers_new_tab(window)),
        "room again"
    );
    run_action(&second, "win.new-tab");
    assert_eq!(second.sheets().len(), 2);
    run_action(&third, "win.reopen-tab");
    assert_eq!(third.sheets().len(), 1, "no closed tab past the bound");
    toasted(&third, "at most 256 tabs");
    run_action(&second, "win.close-tab");
    run_action(&third, "win.reopen-tab");
    assert_eq!(third.sheets().len(), 2, "the closed tab was kept");
    assert_eq!(tabs(&all), MOST_TABS);
    for window in all {
        window.destroy();
    }
    drained();
    // A size beyond the file's bounds is kept as the largest it holds.
    let unshown = Window::new(&registered(), &fresh_settings(), &Session::detached());
    unshown.set_default_size(LARGEST_SIDE + 1, LARGEST_SIDE + 1);
    let kept = unshown.kept().unwrap_or_else(|| panic!("no tab kept"));
    assert_eq!((kept.width, kept.height), (LARGEST_SIDE, LARGEST_SIDE));
    unshown.destroy();
    drained();
}
