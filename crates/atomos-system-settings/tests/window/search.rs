// SPDX-License-Identifier: GPL-3.0-or-later

//! The sidebar and its search: a section per category, System's subpages
//! listed only while a search finds them, a panel found by a keyword's
//! start and by its name, a choice shown and its page fed, Ctrl+F's
//! action, the window at the narrow width, its sidebar a page, and how the
//! panels move: another panel crossfaded to, a subpage of System pushed
//! over System's page and popped again.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem};
use atomos_desktop_testkit::harness::Test;
use atomos_layout::MINIMUM_SIZE;
use atomos_system_settings_model::panel::Panel;

use super::{act, drained, drawn_and_named, nowhere, part, scratch, until, window_on};

/// The tests of this module.
pub(crate) fn search_tests() -> Vec<Test> {
    vec![
        Test::new("the_sidebar_lists_the_panels_by_category", listed),
        Test::new("a_search_lists_the_panels_it_finds", searched),
        Test::new("an_item_activated_shows_its_panel", activated),
        Test::new("the_narrow_window_shows_the_sidebar_as_a_page", narrow),
        Test::new(
            "another_panel_crossfades_to_its_own_navigation_view",
            crossfaded,
        ),
        Test::new(
            "a_subpage_opened_from_system_is_pushed_over_system_s_page",
            pushed,
        ),
    ]
}

/// The titles of the items `sidebar`'s filter keeps, in order.
fn shown(sidebar: &Sidebar) -> Vec<String> {
    let filter = sidebar.filter();
    (0..sidebar.items().n_items())
        .filter_map(|index| sidebar.item(index))
        .filter(|item| filter.as_ref().is_none_or(|filter| filter.match_(item)))
        .filter_map(|item: SidebarItem| item.title().map(|title| title.as_str().to_owned()))
        .collect()
}

/// Without a search, every panel but System's subpages.
fn listed() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let sidebar: Sidebar = part(&window, "sidebar");
    assert_eq!(
        shown(&sidebar),
        [
            "Wi-Fi",
            "Network",
            "Bluetooth",
            "Displays",
            "Sound",
            "Power",
            "Keyboard",
            "System"
        ]
    );
    assert_eq!(sidebar.sections().n_items(), 4);
    window.destroy();
}

/// A search lists what it finds, System's subpages among them, once the
/// entry's delay has passed; Ctrl+F's action opens and closes it; an
/// emptied search lists every panel again.
fn searched() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let sidebar: Sidebar = part(&window, "sidebar");
    let bar: gtk::SearchBar = part(&window, "search_bar");
    window.show_panel(Panel::System);
    act(&window, "win.search", None);
    assert!(bar.is_search_mode());
    window.search("timez");
    until("the search is applied", || {
        shown(&sidebar) == ["System", "Date & Time"]
    });
    drawn_and_named(&window, "search");
    window.search("batt");
    until("the next search is applied", || {
        shown(&sidebar) == ["Power"]
    });
    window.search("");
    until("the emptied search lists every panel", || {
        shown(&sidebar).len() == 8
    });
    act(&window, "win.search", None);
    assert!(!bar.is_search_mode());
    window.destroy();
}

/// An item activated shows its panel and selects it; a subpage selects
/// System's.
fn activated() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let sidebar: Sidebar = part(&window, "sidebar");
    sidebar.emit_by_name::<()>("activated", &[&5_u32]);
    drained();
    assert_eq!(window.shown(), Some(Panel::Power));
    assert_eq!(sidebar.selected(), 5);
    window.show_panel(Panel::About);
    drained();
    assert_eq!(sidebar.selected(), 7);
    sidebar.emit_by_name::<()>("activated", &[&99_u32]);
    drained();
    assert_eq!(window.shown(), Some(Panel::About));
    window.destroy();
}

/// At 360 by 294 the window is one pane: the sidebar a page of boxed
/// lists, and a panel shown in its place.
fn narrow() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.opened_at(Panel::System);
    window.set_default_size(MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    let split: adw::NavigationSplitView = part(&window, "split_view");
    assert!(split.is_collapsed());
    assert!(!split.shows_content());
    assert_eq!(
        atomos_desktop_testkit::layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    drawn_and_named(&window, "narrow");
    window.show_panel(Panel::System);
    drained();
    assert!(split.shows_content());
    drawn_and_named(&window, "narrow-page");
    window.destroy();
}

/// The navigation view of `panel`, a panel of the sidebar, in `panels`.
fn view_of(panels: &adw::ViewStack, panel: Panel) -> adw::NavigationView {
    panels
        .child_by_name(panel.word())
        .and_downcast::<adw::NavigationView>()
        .unwrap_or_else(|| panic!("no navigation view of {panel:?}"))
}

/// The tags of the pages on `view`'s navigation stack, its root first.
fn stacked(view: &adw::NavigationView) -> Vec<String> {
    let pages = view.navigation_stack();
    (0..pages.n_items())
        .filter_map(|index| pages.item(index).and_downcast::<adw::NavigationPage>())
        .filter_map(|page| page.tag().map(String::from))
        .collect()
}

/// Another panel of the sidebar chosen crossfades: the panels' stack is
/// the kit's content stack, and it shows the panel's own navigation view,
/// the panel's page its one page; the panel before keeps its own view.
fn crossfaded() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let panels: adw::ViewStack = part(&window, "panels");
    assert_eq!(
        Transition::of(panels.upcast_ref()),
        Some(Transition::Content)
    );
    window.show_panel(Panel::Network);
    window.show_panel(Panel::Power);
    drained();
    assert_eq!(panels.visible_child_name().as_deref(), Some("power"));
    let power = view_of(&panels, Panel::Power);
    assert_eq!(
        panels.visible_child().as_ref(),
        Some(power.upcast_ref::<gtk::Widget>())
    );
    assert_eq!(stacked(&power), ["power"]);
    // Chosen again, the panel shown stays as it is.
    window.show_panel(Panel::Power);
    drained();
    assert_eq!(stacked(&power), ["power"]);
    assert_eq!(
        power.visible_page(),
        window
            .page(Panel::Power)
            .map(Cast::upcast::<adw::NavigationPage>)
    );
    assert_eq!(stacked(&view_of(&panels, Panel::Network)), ["network"]);
    window.destroy();
}

/// A subpage of System opened from System's page, as its row opens it, is
/// pushed onto System's navigation view over System's page; System chosen
/// again pops it; a subpage reached from another panel is put over
/// System's page without a push, and one reached from a sibling subpage is
/// pushed over System's page in its place.
fn pushed() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let panels: adw::ViewStack = part(&window, "panels");
    window.show_panel(Panel::System);
    drained();
    let system = view_of(&panels, Panel::System);
    assert_eq!(stacked(&system), ["system"]);
    // A push slides; a page put in place does not.
    let pushes = Rc::new(Cell::new(0));
    system.connect_pushed({
        let pushes = Rc::clone(&pushes);
        move |_| pushes.set(pushes.get() + 1)
    });
    act(&window, "win.show-panel", Some(&"about".to_variant()));
    assert_eq!(pushes.get(), 1);
    assert_eq!(panels.visible_child_name().as_deref(), Some("system"));
    assert_eq!(stacked(&system), ["system", "about"]);
    assert_eq!(
        system.visible_page(),
        window
            .page(Panel::About)
            .map(Cast::upcast::<adw::NavigationPage>)
    );
    assert_eq!(window.shown(), Some(Panel::About));
    window.show_panel(Panel::System);
    drained();
    assert_eq!(stacked(&system), ["system"]);
    assert_eq!(system.visible_page_tag().as_deref(), Some("system"));
    window.show_panel(Panel::Power);
    window.show_panel(Panel::Users);
    drained();
    assert_eq!(panels.visible_child_name().as_deref(), Some("system"));
    assert_eq!(stacked(&system), ["system", "users"]);
    assert_eq!(pushes.get(), 1, "from another panel, the crossfade alone");
    // From a sibling subpage: one push over System's page.
    window.show_panel(Panel::DateTime);
    drained();
    assert_eq!(stacked(&system), ["system", "datetime"]);
    assert_eq!(pushes.get(), 2);
    assert_eq!(window.shown(), Some(Panel::DateTime));
    // The subpage shown chosen again stays as it is.
    window.show_panel(Panel::DateTime);
    drained();
    assert_eq!(stacked(&system), ["system", "datetime"]);
    assert_eq!(pushes.get(), 2);
    window.destroy();
}
