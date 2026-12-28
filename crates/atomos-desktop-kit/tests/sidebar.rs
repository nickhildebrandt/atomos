// SPDX-License-Identifier: Apache-2.0

//! The kit's sidebar on a headless display, in libadwaita 1.9's
//! `AdwSidebar` shape: its sections and items, a section bound to a model,
//! its selection, activation and keys, its filter and placeholder, its
//! context menu, its two modes, the focus it takes, its accessibility tree
//! and its pictures.

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::menu;
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};
use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem, SidebarMode, SidebarSection};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_error::said;
use atomos_layout::MINIMUM_SIZE;
use gtk::gdk;

use app::{in_window, unwarned};
use pictures::golden;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("SidebarTest"),
    name: "Sidebar Test",
    summary: "Tests the sidebar",
    about: Label::new("_About Sidebar Test"),
    domain: "atomos-sidebar-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "libadwaita",
            point: Point::Release("1.9"),
            licence: Licence::Lgpl21OrLater,
        },
        copyright: "Copyright The libadwaita Authors",
        authors: &["Alice Mikhaylenko"],
    },
    sources: &[],
    manual: "desktop/sidebar-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "sections_and_items_are_added_inserted_and_removed",
            structure,
        ),
        Test::new("the_items_are_sectioned_as_the_sidebar_is", sectioned_items),
        Test::new("a_bound_section_follows_its_model", bound_models),
        Test::new("a_row_follows_its_item_s_every_change", live_items),
        Test::new(
            "the_selection_and_the_selected_item_move_together",
            selection_both_ways,
        ),
        Test::new(
            "an_item_is_activated_by_click_enter_and_space",
            activation_and_keys,
        ),
        Test::new(
            "the_filter_hides_items_and_the_sections_it_empties",
            filtering,
        ),
        Test::new(
            "a_placeholder_takes_the_place_of_an_empty_list",
            placeholders,
        ),
        Test::new("a_context_menu_is_set_up_before_it_shows", menus_by_pointer),
        Test::new(
            "a_context_menu_is_shown_with_its_content_built",
            menu_built_before_shown,
        ),
        Test::new(
            "the_menu_key_opens_the_selected_or_focused_item_s_menu",
            menus_by_key,
        ),
        Test::new("both_modes_are_switched_at_run_time", modes_at_run_time),
        Test::new("the_sidebar_gives_the_focus_where_it_belongs", focus_given),
        Test::new(
            "every_control_is_named_and_the_trees_are_held",
            tree_and_names,
        ),
        Test::new("the_sidebar_is_drawn_beside_the_content", beside_content),
        Test::new("the_page_mode_fits_the_smallest_window", smallest_page),
        Test::new("the_sidebar_is_drawn_in_the_dark_style", dark_style),
        Test::new(
            "the_sidebar_is_drawn_in_the_high_contrast_style",
            high_contrast_style,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// An item titled `title` with the icon `icon`.
fn entry(title: &str, icon: &str) -> SidebarItem {
    let item = SidebarItem::new(title);
    item.set_icon_name(Some(icon));
    item
}

/// The sidebar the pictures show: a titled section of places, one with a
/// subtitle, and an untitled one whose item has a suffix.
fn places() -> Sidebar {
    let sidebar = Sidebar::new();
    let places = SidebarSection::new();
    places.set_title(Some("Places"));
    for (title, icon) in [
        ("Home", "user-home-symbolic"),
        ("Documents", "folder-documents-symbolic"),
        ("Music", "folder-music-symbolic"),
    ] {
        places.append(&entry(title, icon));
    }
    if let Some(documents) = places.item(1) {
        documents.set_subtitle(Some("~/Documents"));
    }
    let devices = SidebarSection::new();
    let trash = entry("Trash", "user-trash-symbolic");
    let empty = gtk::Button::builder()
        .icon_name("edit-clear-all-symbolic")
        .tooltip_text("Empty Trash")
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    empty.update_property(&[gtk::accessible::Property::Label("Empty Trash")]);
    trash.set_suffix(Some(empty.upcast_ref::<gtk::Widget>()));
    devices.append(&trash);
    devices.append(&entry("Network", "network-workgroup-symbolic"));
    sidebar.append(&places);
    sidebar.append(&devices);
    sidebar
}

/// The titles of a model's items, in order.
fn titles_of(model: &impl IsA<gio::ListModel>) -> Vec<String> {
    model
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|object| object.downcast::<SidebarItem>().ok())
        .map(|item| item.title().unwrap_or_default())
        .collect()
}

/// Every widget under `root`, depth first, whose type is named `name`.
fn widgets_named(root: &gtk::Widget, name: &str) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        if widget.type_().name() == name {
            found.push(widget.clone());
        }
        found.extend(widgets_named(&widget, name));
        child = widget.next_sibling();
    }
    found
}

/// The sidebar's navigation list.
fn navigation_list(sidebar: &Sidebar) -> gtk::ListBox {
    widgets_named(sidebar.upcast_ref(), "GtkListBox")
        .into_iter()
        .find(|list| list.has_css_class("navigation-sidebar"))
        .and_downcast()
        .unwrap_or_else(|| panic!("the sidebar has no navigation list"))
}

/// The rows of the navigation list, shown or not.
fn navigation_rows(sidebar: &Sidebar) -> Vec<gtk::ListBoxRow> {
    widgets_named(sidebar.upcast_ref(), "AtomosKitSidebarRow")
        .into_iter()
        .filter_map(|row| row.downcast::<gtk::ListBoxRow>().ok())
        .collect()
}

/// The rows of the page's boxed lists, shown or not.
fn page_rows(sidebar: &Sidebar) -> Vec<adw::ActionRow> {
    widgets_named(sidebar.upcast_ref(), "AtomosKitSidebarPageRow")
        .into_iter()
        .filter_map(|row| row.downcast::<adw::ActionRow>().ok())
        .collect()
}

/// The page's groups.
fn page_groups(sidebar: &Sidebar) -> Vec<adw::PreferencesGroup> {
    widgets_named(sidebar.upcast_ref(), "AdwPreferencesGroup")
        .into_iter()
        .filter_map(|group| group.downcast::<adw::PreferencesGroup>().ok())
        .collect()
}

/// The text of the label of a navigation row's with `class`, where it is
/// shown.
fn row_text(row: &gtk::ListBoxRow, class: &str) -> Option<String> {
    widgets_named(row.upcast_ref(), "GtkLabel")
        .into_iter()
        .find(|label| label.has_css_class(class))
        .filter(gtk::Widget::is_visible)
        .and_downcast::<gtk::Label>()
        .map(|label| label.label().to_string())
}

/// The context menu the sidebar shows: the kit's, which the sidebar holds.
#[track_caller]
fn shown_menu(sidebar: &Sidebar) -> gtk::PopoverMenu {
    menu::shown(sidebar).unwrap_or_else(|| panic!("the sidebar shows no context menu"))
}

/// Presses `key` with `modifiers` on `widget` as GTK hands a key to the
/// focused widget: through its class's key bindings. Whether a binding
/// took it.
fn press(widget: &impl IsA<gtk::Widget>, key: gdk::Key, modifiers: gdk::ModifierType) -> bool {
    let widget = widget.as_ref();
    let shortcut = widget
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .find(|shortcut| {
            shortcut
                .trigger()
                .and_downcast::<gtk::KeyvalTrigger>()
                .is_some_and(|trigger| trigger.keyval() == key && trigger.modifiers() == modifiers)
        });
    let taken = shortcut.is_some_and(|shortcut| {
        shortcut.action().is_some_and(|action| {
            action.activate(
                gtk::ShortcutActionFlags::EXCLUSIVE,
                widget,
                shortcut.arguments().as_ref(),
            )
        })
    });
    drained();
    taken
}

/// The window the pictures show: a navigation split view, the sidebar of
/// places beside its content, or collapsed to the sidebar's page -- with
/// one item fewer in each section, so that both are seen in the smallest
/// window; the sidebar's mode bound to the split view, as an app binds it.
fn split(collapsed: bool, width: i32, height: i32) -> (adw::ApplicationWindow, Sidebar) {
    let sidebar = places();
    if collapsed {
        for index in [4, 2] {
            let item = sidebar
                .item(index)
                .unwrap_or_else(|| panic!("no item {index}"));
            if let Some(section) = item.section() {
                section.remove(&item);
            }
        }
    }
    let view = adw::NavigationSplitView::new();
    view.bind_property("collapsed", &sidebar, "mode")
        .transform_to(|_, collapsed: bool| Some(SidebarMode::collapsed(collapsed)))
        .sync_create()
        .build();
    let side = adw::ToolbarView::new();
    side.add_top_bar(&adw::HeaderBar::new());
    side.set_content(Some(&sidebar));
    view.set_sidebar(Some(
        &adw::NavigationPage::builder()
            .title("Files")
            .child(&side)
            .build(),
    ));
    let content = adw::ToolbarView::new();
    content.add_top_bar(&adw::HeaderBar::new());
    content.set_content(Some(
        &adw::StatusPage::builder()
            .icon_name("user-home-symbolic")
            .title("Home")
            .build(),
    ));
    view.set_content(Some(
        &adw::NavigationPage::builder()
            .title("Home")
            .child(&content)
            .build(),
    ));
    view.set_collapsed(collapsed);
    view.set_show_content(false);
    let window = in_window(&PROGRAM, &view, width, height);
    (window, sidebar)
}

/// `window` drawn, held to its golden `id`/`name`.
#[track_caller]
fn held_to(window: &adw::ApplicationWindow, id: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(&format!("sidebar-{id}"), name))
        .unwrap_or_else(|error| panic!("{id} {name}: {}", said(&error)));
}

fn structure() {
    let sidebar = Sidebar::default();
    assert_eq!(sidebar.sections().n_items(), 0);
    assert_eq!(sidebar.items().n_items(), 0);
    assert_eq!(sidebar.selected(), gtk::INVALID_LIST_POSITION);
    let first = SidebarSection::default();
    let second = SidebarSection::new();
    let third = SidebarSection::new();
    // A title and a menu set before the section is in a sidebar.
    second.set_title(Some("Second"));
    second.set_menu_model(Some(gio::Menu::new().upcast_ref::<gio::MenuModel>()));
    sidebar.append(&second);
    sidebar.prepend(&first);
    sidebar.insert(&third, 1);
    // Already in a sidebar: not added again.
    sidebar.insert(&first, 2);
    let sections: Vec<SidebarSection> = sidebar.sections().iter().flatten().collect();
    assert_eq!(sections, [first.clone(), third.clone(), second.clone()]);
    assert_eq!(sidebar.section(1).as_ref(), Some(&third));
    assert_eq!(sidebar.section(3), None);
    assert_eq!(first.sidebar().as_ref(), Some(&sidebar));
    let moved = Rc::new(Cell::new(0));
    let item = |title: &str| {
        let item = SidebarItem::new(title);
        item.connect_section_notify({
            let moved = moved.clone();
            move |_| moved.set(moved.get() + 1)
        });
        item
    };
    let (alpha, bravo, mike, zulu, late, last) = (
        item("alpha"),
        item("bravo"),
        item("mike"),
        item("zulu"),
        item("late"),
        item("last"),
    );
    let (charlie, delta) = (item("charlie"), item("delta"));
    assert_eq!(
        (alpha.index(), alpha.section_index(), alpha.section()),
        (0, 0, None)
    );
    first.append(&alpha);
    first.append(&bravo);
    first.prepend(&zulu);
    first.insert(&mike, 2);
    first.insert(&late, 99);
    first.insert(&last, -5);
    third.append(&charlie);
    second.append(&delta);
    // Already in a section: not added to another.
    second.append(&alpha);
    assert_eq!(moved.get(), 8);
    assert_eq!(
        titles_of(&sidebar.items()),
        [
            "zulu", "alpha", "mike", "bravo", "late", "last", "charlie", "delta"
        ]
    );
    // The items' model says they are items.
    let items = sidebar.items();
    assert_eq!(items.item_type(), SidebarItem::static_type());
    for (index, item) in items.iter::<SidebarItem>().flatten().enumerate() {
        assert_eq!(item.index(), u32::try_from(index).unwrap_or(u32::MAX));
        assert_eq!(sidebar.item(item.index()).as_ref(), Some(&item));
    }
    assert_eq!((charlie.section_index(), charlie.index()), (0, 6));
    assert_eq!(delta.section().as_ref(), Some(&second));
    assert_eq!(first.item(0).as_ref(), Some(&zulu));
    assert_eq!(first.item(6), None);
    assert_eq!(sidebar.item(8), None);
    // An item of another section is not taken out of this one.
    first.remove(&charlie);
    assert_eq!(charlie.section().as_ref(), Some(&third));
    first.remove(&mike);
    assert_eq!(mike.section(), None);
    assert_eq!(
        (
            mike.index(),
            bravo.section_index(),
            bravo.index(),
            charlie.index()
        ),
        (0, 2, 2, 5)
    );
    // A section taken out counts its own items alone.
    sidebar.remove(&third);
    sidebar.remove(&third);
    assert_eq!(third.sidebar(), None);
    assert_eq!((charlie.index(), delta.index()), (0, 5));
    assert_eq!(
        titles_of(&sidebar.items()),
        ["zulu", "alpha", "bravo", "late", "last", "delta"]
    );
    first.remove_all();
    assert_eq!(first.items().n_items(), 0);
    assert_eq!(alpha.section(), None);
    sidebar.remove_all();
    assert_eq!(sidebar.sections().n_items(), 0);
    assert_eq!(sidebar.items().n_items(), 0);
    assert_eq!(second.sidebar(), None);
    assert_eq!(delta.index(), 0);
    unwarned();
}

fn sectioned_items() {
    let sidebar = places();
    let items = sidebar.items();
    let sectioned = items
        .dynamic_cast_ref::<gtk::SectionModel>()
        .unwrap_or_else(|| panic!("the items are not sectioned"));
    assert_eq!(sectioned.section(0), (0, 3));
    assert_eq!(sectioned.section(2), (0, 3));
    assert_eq!(sectioned.section(3), (3, 5));
    unwarned();
}

fn bound_models() {
    let titled = |object: &glib::Object| SidebarItem::new(&object.property::<String>("string"));
    let store = gio::ListStore::new::<gtk::StringObject>();
    store.append(&gtk::StringObject::new("one"));
    let section = SidebarSection::new();
    let by_hand = SidebarItem::new("by hand");
    section.append(&by_hand);
    let sidebar = Sidebar::new();
    sidebar.append(&SidebarSection::new());
    sidebar.append(&section);
    section.bind_model(Some(&store), titled);
    assert_eq!(titles_of(&section.items()), ["one"]);
    assert_eq!(by_hand.section(), None);
    store.append(&gtk::StringObject::new("two"));
    store.insert(0, &gtk::StringObject::new("zero"));
    assert_eq!(titles_of(&sidebar.items()), ["zero", "one", "two"]);
    store.remove(1);
    assert_eq!(titles_of(&section.items()), ["zero", "two"]);
    let two = section.item(1).unwrap_or_else(|| panic!("no second item"));
    assert_eq!((two.section_index(), two.index()), (1, 1));
    // The model's alone: nothing changes by hand.
    section.append(&by_hand);
    section.prepend(&by_hand);
    section.insert(&by_hand, 0);
    section.remove(&two);
    section.remove_all();
    assert_eq!(titles_of(&section.items()), ["zero", "two"]);
    store.splice(
        0,
        1,
        &[gtk::StringObject::new("a"), gtk::StringObject::new("b")],
    );
    assert_eq!(titles_of(&section.items()), ["a", "b", "two"]);
    assert_eq!(two.index(), 2);
    // Bound to another model, the first is no longer followed.
    let other = gio::ListStore::new::<gtk::StringObject>();
    other.append(&gtk::StringObject::new("other"));
    section.bind_model(Some(&other), titled);
    store.append(&gtk::StringObject::new("ignored"));
    assert_eq!(titles_of(&section.items()), ["other"]);
    assert_eq!(two.section(), None);
    // Unbound, it is empty and the section's own again.
    section.bind_model(None::<&gio::ListStore>, titled);
    assert_eq!(section.items().n_items(), 0);
    section.append(&by_hand);
    assert_eq!(titles_of(&sidebar.items()), ["by hand"]);
    // A bound section that goes away no longer follows its model.
    let gone = SidebarSection::new();
    gone.bind_model(Some(&other), titled);
    let items = gone.items();
    drop(gone);
    other.append(&gtk::StringObject::new("after"));
    assert_eq!(titles_of(&items), ["other"]);
    unwarned();
}

fn live_items() {
    let sidebar = Sidebar::new();
    let section = SidebarSection::new();
    let item = SidebarItem::new("Title");
    section.append(&item);
    sidebar.append(&section);
    let window = in_window(&PROGRAM, &sidebar, 400, 300);
    let said_changes = Rc::new(RefCell::new(Vec::new()));
    item.connect_notify_local(None, {
        let said_changes = said_changes.clone();
        move |_, property| said_changes.borrow_mut().push(property.name().to_owned())
    });
    let row = || {
        navigation_rows(&sidebar)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("no row"))
    };
    let image = || {
        widgets_named(row().upcast_ref(), "GtkImage")
            .into_iter()
            .next()
            .and_downcast::<gtk::Image>()
            .unwrap_or_else(|| panic!("no icon"))
    };
    assert_eq!(row_text(&row(), "title").as_deref(), Some("Title"));
    assert_eq!(row_text(&row(), "subtitle"), None);
    assert!(!image().is_visible());
    // The same value again says nothing.
    item.set_title(Some("Title"));
    item.set_title(Some("Other"));
    assert_eq!(row_text(&row(), "title").as_deref(), Some("Other"));
    item.set_subtitle(Some("Below"));
    item.set_subtitle(Some("Below"));
    assert_eq!(row_text(&row(), "subtitle").as_deref(), Some("Below"));
    item.set_icon_name(Some("folder-symbolic"));
    item.set_icon_name(Some("folder-symbolic"));
    assert!(image().is_visible());
    assert_eq!(image().icon_name().as_deref(), Some("folder-symbolic"));
    item.set_tooltip(Some("<b>Tip</b>"));
    item.set_tooltip(Some("<b>Tip</b>"));
    assert_eq!(row().tooltip_markup().as_deref(), Some("<b>Tip</b>"));
    item.set_use_underline(true);
    item.set_use_underline(true);
    assert!(
        widgets_named(row().upcast_ref(), "GtkLabel")
            .into_iter()
            .filter_map(|label| label.downcast::<gtk::Label>().ok())
            .any(|label| label.uses_underline())
    );
    let suffix = gtk::Label::new(Some("12"));
    item.set_suffix(Some(suffix.upcast_ref::<gtk::Widget>()));
    item.set_suffix(Some(suffix.upcast_ref::<gtk::Widget>()));
    assert!(suffix.is_ancestor(&row()));
    item.set_enabled(false);
    item.set_enabled(false);
    assert!(!row().is_sensitive());
    item.set_visible(false);
    item.set_visible(false);
    assert!(!row().is_visible());
    assert!(!accessibility::tree(&window).contains("Other"));
    item.set_visible(true);
    item.set_enabled(true);
    item.set_subtitle(None::<&str>);
    assert_eq!(row_text(&row(), "subtitle"), None);
    // In page mode, the action row follows the item the same.
    sidebar.set_mode(SidebarMode::Page);
    let action = page_rows(&sidebar)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no page row"));
    assert_eq!(action.title(), "Other");
    assert!(suffix.is_ancestor(&action));
    item.set_subtitle(Some("Again"));
    assert_eq!(action.subtitle().as_deref(), Some("Again"));
    item.set_suffix(None::<&gtk::Widget>);
    assert_eq!(suffix.parent(), None);
    assert_eq!(
        *said_changes.borrow(),
        [
            "title",
            "subtitle",
            "icon-name",
            "tooltip",
            "use-underline",
            "suffix",
            "enabled",
            "visible",
            "visible",
            "enabled",
            "subtitle",
            "subtitle",
            "suffix",
        ]
    );
    window.destroy();
    unwarned();
}

fn selection_both_ways() {
    let sidebar = places();
    // The first item added to an empty sidebar is selected.
    assert_eq!(sidebar.selected(), 0);
    let window = in_window(&PROGRAM, &sidebar, 400, 400);
    let said_changes = Rc::new(Cell::new((0, 0)));
    sidebar.connect_selected_notify({
        let said_changes = said_changes.clone();
        move |_| said_changes.set((said_changes.get().0 + 1, said_changes.get().1))
    });
    sidebar.connect_selected_item_notify({
        let said_changes = said_changes.clone();
        move |_| said_changes.set((said_changes.get().0, said_changes.get().1 + 1))
    });
    let selected_title = || sidebar.selected_item().and_then(|item| item.title());
    sidebar.set_selected(2);
    sidebar.set_selected(2);
    assert_eq!(selected_title().as_deref(), Some("Music"));
    assert!(sidebar.items().is_selected(2));
    assert_eq!(said_changes.get(), (1, 1));
    let list = navigation_list(&sidebar);
    let rows = navigation_rows(&sidebar);
    assert_eq!(list.selected_row().as_ref(), Some(&rows[2]));
    // Selected through the items' model, which says every change.
    let items = sidebar.items();
    let told = Rc::new(RefCell::new(Vec::new()));
    items.connect_selection_changed({
        let told = told.clone();
        move |_, position, count| told.borrow_mut().push((position, count))
    });
    assert!(items.select_item(3, true));
    assert_eq!(sidebar.selected(), 3);
    assert_eq!(told.take(), [(2, 2)]);
    assert_eq!(list.selected_row().as_ref(), Some(&rows[3]));
    let range = items.selection_in_range(0, 5);
    assert_eq!((range.size(), range.contains(3)), (1, true));
    assert!(items.unselect_item(3));
    assert_eq!(sidebar.selected(), gtk::INVALID_LIST_POSITION);
    assert!(items.select_item(3, true));
    // Selected in the list.
    list.select_row(Some(&rows[1]));
    assert_eq!(sidebar.selected(), 1);
    // Past the last item, none.
    sidebar.set_selected(99);
    assert_eq!(
        (sidebar.selected(), sidebar.selected_item()),
        (gtk::INVALID_LIST_POSITION, None)
    );
    assert_eq!(list.selected_row(), None);
    // An item put before the selected one moves its index along; the
    // items' model says the change.
    sidebar.set_selected(1);
    let changed = Rc::new(RefCell::new(Vec::new()));
    items.connect_items_changed({
        let changed = changed.clone();
        move |_, position, removed, added| changed.borrow_mut().push((position, removed, added))
    });
    let places = sidebar.section(0).unwrap_or_else(|| panic!("no places"));
    places.prepend(&SidebarItem::new("Recent"));
    assert_eq!(changed.take(), [(0, 0, 1)]);
    assert_eq!(sidebar.selected(), 2);
    assert_eq!(selected_title().as_deref(), Some("Documents"));
    // The selected item taken out leaves none selected.
    if let Some(documents) = sidebar.selected_item() {
        places.remove(&documents);
    }
    assert_eq!(sidebar.selected(), gtk::INVALID_LIST_POSITION);
    // A sidebar of empty sections selects its first item once it has one.
    let empty = Sidebar::new();
    let section = SidebarSection::new();
    empty.append(&section);
    assert_eq!(empty.selected(), gtk::INVALID_LIST_POSITION);
    section.append(&SidebarItem::new("First"));
    section.append(&SidebarItem::new("Second"));
    assert_eq!(empty.selected(), 0);
    window.destroy();
    unwarned();
}

fn activation_and_keys() {
    let sidebar = places();
    let entry_field = gtk::Entry::new();
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.append(&entry_field);
    column.append(&sidebar);
    let window = in_window(&PROGRAM, &column, 400, 500);
    let activated = Rc::new(RefCell::new(Vec::new()));
    sidebar.connect_activated({
        let activated = activated.clone();
        move |_, index| activated.borrow_mut().push(index)
    });
    let list = navigation_list(&sidebar);
    let rows = navigation_rows(&sidebar);
    // A click activates the row: its activation.
    assert!(rows[2].activate());
    assert_eq!((activated.take(), sidebar.selected()), (vec![2], 2));
    // A disabled item is not activated, and the keys pass over it.
    let music = sidebar.item(2).unwrap_or_else(|| panic!("no music"));
    music.set_enabled(false);
    rows[2].activate();
    assert_eq!(activated.take(), Vec::<u32>::new());
    assert_eq!(sidebar.selected(), 2);
    // The arrows, Home and End move the selection, Enter and Space
    // activate.
    assert!(press(&list, gdk::Key::Home, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 0);
    assert_eq!(
        gtk::prelude::RootExt::focus(&window).as_ref(),
        Some(rows[0].upcast_ref())
    );
    assert!(press(&list, gdk::Key::Down, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 1);
    // The disabled item cannot be selected.
    assert!(press(&list, gdk::Key::Down, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 1);
    assert!(press(&list, gdk::Key::Down, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 3);
    assert!(press(&list, gdk::Key::End, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 4);
    assert!(press(&list, gdk::Key::Up, gdk::ModifierType::empty()));
    assert_eq!(sidebar.selected(), 3);
    // Enter and Space activate the focused row through the window.
    assert!(press(&window, gdk::Key::Return, gdk::ModifierType::empty()));
    assert!(press(&window, gdk::Key::space, gdk::ModifierType::empty()));
    assert_eq!(activated.take(), vec![3, 3]);
    music.set_enabled(true);
    // An invisible item is not drawn.
    music.set_visible(false);
    assert!(!rows[2].is_visible());
    assert!(!accessibility::tree(&window).contains("\"Music\""));
    music.set_visible(true);
    // Tab reaches the list from the field before it, and leaves it again
    // rather than walking its rows.
    entry_field.grab_focus();
    let focused_row = || {
        gtk::prelude::RootExt::focus(&window)
            .and_then(|focus| focus.ancestor(gtk::ListBoxRow::static_type()))
            .filter(|row| row.is_ancestor(&list))
    };
    let mut steps = 0;
    while focused_row().is_none() && steps < 8 {
        window.child_focus(gtk::DirectionType::TabForward);
        steps += 1;
    }
    let reached = focused_row().unwrap_or_else(|| panic!("Tab never reached the list"));
    assert!(reached.is::<gtk::ListBoxRow>());
    window.child_focus(gtk::DirectionType::TabForward);
    assert!(
        focused_row().is_none_or(|row| row == reached),
        "Tab walked on through the list's rows"
    );
    window.destroy();
    unwarned();
}

/// A filter of the items whose title holds what the query holds, and the
/// query.
fn searching() -> (gtk::CustomFilter, Rc<RefCell<String>>) {
    let query = Rc::new(RefCell::new(String::new()));
    let filter = gtk::CustomFilter::new({
        let query = query.clone();
        move |object| {
            object
                .downcast_ref::<SidebarItem>()
                .and_then(SidebarItem::title)
                .is_some_and(|title| title.contains(query.borrow().as_str()))
        }
    });
    (filter, query)
}

/// Asks `filter` for `text`, and lets the sidebar follow.
fn searched_for(filter: &gtk::CustomFilter, query: &RefCell<String>, text: &str) {
    text.clone_into(&mut query.borrow_mut());
    filter.changed(gtk::FilterChange::Different);
    drained();
}

/// The titles of the rows the navigation list shows.
fn shown_titles(sidebar: &Sidebar) -> Vec<String> {
    navigation_rows(sidebar)
        .iter()
        .filter(|row| row.is_visible())
        .filter_map(|row| row_text(row, "title"))
        .collect()
}

/// The navigation list's headers: a title's text, or `separator`.
fn headers_of(sidebar: &Sidebar) -> Vec<String> {
    navigation_rows(sidebar)
        .iter()
        .filter_map(gtk::ListBoxRow::header)
        .map(|header| {
            widgets_named(&header, "GtkLabel")
                .into_iter()
                .next()
                .and_downcast::<gtk::Label>()
                .map_or_else(|| "separator".to_owned(), |label| label.label().to_string())
        })
        .collect()
}

fn filtering() {
    let sidebar = places();
    let window = in_window(&PROGRAM, &sidebar, 400, 400);
    let said_changes = Rc::new(Cell::new(0));
    sidebar.connect_filter_notify({
        let said_changes = said_changes.clone();
        move |_| said_changes.set(said_changes.get() + 1)
    });
    let (filter, query) = searching();
    sidebar.set_filter(Some(filter.upcast_ref::<gtk::Filter>()));
    sidebar.set_filter(Some(filter.upcast_ref::<gtk::Filter>()));
    assert_eq!(said_changes.get(), 1);
    assert_eq!(sidebar.filter().as_ref(), Some(filter.upcast_ref()));
    assert_eq!(headers_of(&sidebar), ["Places", "separator"]);
    // The selection is kept while the filter keeps its item, and while it
    // hides it.
    sidebar.set_selected(1);
    searched_for(&filter, &query, "Doc");
    assert_eq!(shown_titles(&sidebar), ["Documents"]);
    // The untitled section has no item left, and no separator.
    assert_eq!(headers_of(&sidebar), ["Places"]);
    let list = navigation_list(&sidebar);
    assert_eq!(sidebar.selected(), 1);
    assert!(list.selected_row().is_some());
    searched_for(&filter, &query, "Trash");
    // The first row of an untitled first section has no header.
    assert_eq!(headers_of(&sidebar), Vec::<String>::new());
    assert_eq!(sidebar.selected(), 1);
    assert_eq!(list.selected_row(), None);
    searched_for(&filter, &query, "");
    assert_eq!(shown_titles(&sidebar).len(), 5);
    assert_eq!(
        list.selected_row()
            .and_then(|row| row_text(&row, "title"))
            .as_deref(),
        Some("Documents")
    );
    // In page mode, a group without an item left is hidden.
    sidebar.set_mode(SidebarMode::Page);
    searched_for(&filter, &query, "Trash");
    let visible: Vec<bool> = page_groups(&sidebar)
        .iter()
        .map(WidgetExt::is_visible)
        .collect();
    assert_eq!(visible, [false, true]);
    sidebar.set_filter(None::<&gtk::Filter>);
    assert_eq!(said_changes.get(), 2);
    sidebar.set_mode(SidebarMode::Sidebar);
    assert_eq!(shown_titles(&sidebar).len(), 5);
    // The suffix moved from row to row with every change, and is in the
    // one row of its item.
    let trash = sidebar
        .item(3)
        .and_then(|item| item.suffix())
        .unwrap_or_else(|| panic!("no suffix"));
    assert!(trash.is_ancestor(&navigation_rows(&sidebar)[3]));
    window.destroy();
    unwarned();
}

fn placeholders() {
    let sidebar = places();
    let window = in_window(&PROGRAM, &sidebar, 400, 400);
    let said_changes = Rc::new(Cell::new(0));
    sidebar.connect_placeholder_notify({
        let said_changes = said_changes.clone();
        move |_| said_changes.set(said_changes.get() + 1)
    });
    let placeholder = adw::StatusPage::builder()
        .icon_name("edit-find-symbolic")
        .title("No Results")
        .build();
    sidebar.set_placeholder(Some(placeholder.upcast_ref::<gtk::Widget>()));
    sidebar.set_placeholder(Some(placeholder.upcast_ref::<gtk::Widget>()));
    assert_eq!(said_changes.get(), 1);
    let (filter, query) = searching();
    sidebar.set_filter(Some(filter.upcast_ref::<gtk::Filter>()));
    // Nothing left: the placeholder in the list's place.
    assert!(!placeholder.is_child_visible());
    searched_for(&filter, &query, "nothing at all");
    assert!(placeholder.is_child_visible());
    assert!(sidebar.has_css_class("empty"));
    let scrolled = navigation_list(&sidebar)
        .ancestor(gtk::ScrolledWindow::static_type())
        .unwrap_or_else(|| panic!("the list scrolls in nothing"));
    assert!(!scrolled.is_child_visible());
    // In page mode as well, and gone where an item is left.
    sidebar.set_mode(SidebarMode::Page);
    assert!(placeholder.is_child_visible());
    searched_for(&filter, &query, "Trash");
    assert!(!placeholder.is_child_visible());
    assert!(!sidebar.has_css_class("empty"));
    // Another placeholder takes the first's place; none leaves the page.
    let other = gtk::Label::new(Some("Nothing"));
    sidebar.set_placeholder(Some(other.upcast_ref::<gtk::Widget>()));
    assert_eq!(placeholder.parent(), None);
    assert!(placeholder.is_child_visible());
    searched_for(&filter, &query, "nothing at all");
    assert!(other.is_child_visible());
    sidebar.set_placeholder(None::<&gtk::Widget>);
    assert_eq!(other.parent(), None);
    assert_eq!(said_changes.get(), 3);
    let page = widgets_named(sidebar.upcast_ref(), "AdwPreferencesPage")
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no page"));
    assert!(page.is_child_visible());
    window.destroy();
    unwarned();
}

/// What `setup-menu` was told, each item's title with whether the menu
/// was shown when it was told.
type MenuSetUps = Vec<(Option<String>, bool)>;

/// What `setup-menu` tells, recorded.
fn asked_of(sidebar: &Sidebar) -> Rc<RefCell<MenuSetUps>> {
    let asked = Rc::new(RefCell::new(MenuSetUps::new()));
    sidebar.connect_setup_menu({
        let asked = asked.clone();
        move |sidebar, item| {
            asked.borrow_mut().push((
                item.and_then(SidebarItem::title),
                menu::shown(sidebar).is_some(),
            ));
        }
    });
    asked
}

/// The first item `setup-menu` was told of, and forgets what it was told.
fn first_asked(asked: &RefCell<MenuSetUps>) -> Option<String> {
    asked.take().into_iter().next().and_then(|(title, _)| title)
}

/// A sidebar of places in a window, whose items have a context menu.
fn with_menu() -> (adw::ApplicationWindow, Sidebar, gio::Menu) {
    let sidebar = places();
    let model = gio::Menu::new();
    label::append_entry(&model, Label::new("_Copy"), "app.copy", |message| {
        message.identifier.to_owned()
    });
    sidebar.set_menu_model(Some(model.upcast_ref::<gio::MenuModel>()));
    let window = in_window(&PROGRAM, &sidebar, 400, 400);
    (window, sidebar, model)
}

/// The list `row` is in.
fn list_of(row: &impl IsA<gtk::Widget>) -> gtk::ListBox {
    row.as_ref()
        .parent()
        .and_downcast()
        .unwrap_or_else(|| panic!("the row is in no list"))
}

/// The context menu's gesture on `list`: the long press, or the secondary
/// click.
fn gesture_on(list: &gtk::ListBox, long: bool) -> gtk::Gesture {
    list.observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::Gesture>().ok())
        .find(|gesture| {
            if long {
                gesture.is::<gtk::GestureLongPress>()
            } else {
                gesture
                    .downcast_ref::<gtk::GestureClick>()
                    .is_some_and(|click| click.button() == gdk::BUTTON_SECONDARY)
            }
        })
        .unwrap_or_else(|| panic!("no gesture"))
}

/// Where 10, 8 of `row` is in its list.
fn in_list(row: &impl IsA<gtk::Widget>) -> (f64, f64) {
    let at = row
        .as_ref()
        .compute_point(&list_of(row), &gtk::graphene::Point::new(10.0, 8.0))
        .unwrap_or_else(|| panic!("the row is not in its list"));
    (f64::from(at.x()), f64::from(at.y()))
}

/// Clicks `row` with the secondary button, at 10, 8 of it.
fn secondary_click(row: &impl IsA<gtk::Widget>) {
    let (x, y) = in_list(row);
    gesture_on(&list_of(row), false).emit_by_name::<()>("pressed", &[&1_i32, &x, &y]);
    drained();
}

/// Closes `menu`, and waits until `setup-menu` is told so and the menu
/// is taken away.
#[track_caller]
fn menu_closed_for(menu: &gtk::PopoverMenu, asked: &RefCell<MenuSetUps>) {
    menu.popdown();
    until_undrained("the menu's set-up undone", || {
        asked.borrow().last().is_some_and(|last| last.0.is_none())
    });
    until_undrained("the menu removed", || menu.parent().is_none());
    asked.take();
}

fn menus_by_pointer() {
    let sidebar = places();
    let window = in_window(&PROGRAM, &sidebar, 400, 400);
    let asked = asked_of(&sidebar);
    // Without a menu model, nothing opens, and no key is taken.
    let rows = navigation_rows(&sidebar);
    assert!(!gtk::test_accessible_has_property(
        &rows[0],
        gtk::AccessibleProperty::HasPopup
    ));
    secondary_click(&rows[0]);
    assert!(!press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    assert_eq!(asked.take(), MenuSetUps::new());
    let model = gio::Menu::new();
    label::append_entry(&model, Label::new("_Copy"), "app.copy", |message| {
        message.identifier.to_owned()
    });
    sidebar.set_menu_model(Some(model.upcast_ref::<gio::MenuModel>()));
    sidebar.set_menu_model(Some(model.upcast_ref::<gio::MenuModel>()));
    // The rows are made again, and laid out before they are clicked.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let rows = navigation_rows(&sidebar);
    assert!(gtk::test_accessible_has_property(
        &rows[0],
        gtk::AccessibleProperty::HasPopup
    ));
    // A secondary click: set up for its item, then shown where it was.
    secondary_click(&rows[1]);
    assert_eq!(
        asked.borrow().as_slice(),
        [(Some("Documents".to_owned()), false)]
    );
    let menu = shown_menu(&sidebar);
    assert!(rows[1].has_css_class("has-open-popup"));
    assert_eq!(menu.menu_model().as_ref(), Some(model.upcast_ref()));
    let (_, pointed) = menu.pointing_to();
    let below = rows[1]
        .compute_point(&sidebar, &gtk::graphene::Point::new(10.0, 8.0))
        .unwrap_or_else(|| panic!("the row is not in the sidebar"));
    assert_eq!(
        (f64::from(pointed.x()), f64::from(pointed.y())),
        (f64::from(below.x()).floor(), f64::from(below.y()).floor())
    );
    // While it is open, another row's menu is not asked for.
    secondary_click(&rows[2]);
    assert_eq!(asked.borrow().len(), 1);
    assert_eq!(shown_menu(&sidebar), menu);
    menu_closed_for(&menu, &asked);
    assert!(!rows[1].has_css_class("has-open-popup"));
    // A long press does the same.
    let (x, y) = in_list(&rows[3]);
    gesture_on(&list_of(&rows[3]), true).emit_by_name::<()>("pressed", &[&x, &y]);
    assert_eq!(first_asked(&asked).as_deref(), Some("Trash"));
    until_undrained("the row's menu shown", || menu::shown(&sidebar).is_some());
    menu_closed_for(&shown_menu(&sidebar), &asked);
    // Below the last row, no row's menu opens.
    let list = navigation_list(&sidebar);
    gesture_on(&list, false).emit_by_name::<()>(
        "pressed",
        &[&1_i32, &10.0_f64, &f64::from(list.height() + 10)],
    );
    assert_eq!(asked.take(), MenuSetUps::new());
    // A section's own menu takes the sidebar's place for its items.
    let section_menu = gio::Menu::new();
    label::append_entry(
        &section_menu,
        Label::new("_Eject"),
        "app.eject",
        |message| message.identifier.to_owned(),
    );
    let devices = sidebar.section(1).unwrap_or_else(|| panic!("no devices"));
    devices.set_menu_model(Some(section_menu.upcast_ref::<gio::MenuModel>()));
    devices.set_menu_model(Some(section_menu.upcast_ref::<gio::MenuModel>()));
    secondary_click(&navigation_rows(&sidebar)[4]);
    let menu = shown_menu(&sidebar);
    assert_eq!(menu.menu_model().as_ref(), Some(section_menu.upcast_ref()));
    // A rebuild closes an open menu.
    sidebar.set_mode(SidebarMode::Page);
    assert!(!menu.is_visible());
    menu_closed_for(&menu, &asked);
    // A rebuild takes away a menu asked for and not yet open, said closed.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (x, y) = in_list(&page_rows(&sidebar)[0]);
    gesture_on(&list_of(&page_rows(&sidebar)[0]), false)
        .emit_by_name::<()>("pressed", &[&1_i32, &x, &y]);
    sidebar.set_mode(SidebarMode::Sidebar);
    until_undrained("the menu's set-up undone", || {
        asked.borrow().last().is_some_and(|last| last.0.is_none())
    });
    asked.take();
    assert!(menu::shown(&sidebar).is_none());
    sidebar.set_mode(SidebarMode::Page);
    // An item taken out while its menu is open, its row laid out first.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    secondary_click(&page_rows(&sidebar)[0]);
    let menu = shown_menu(&sidebar);
    let home = sidebar.item(0).unwrap_or_else(|| panic!("no home"));
    if let Some(places) = home.section() {
        places.remove(&home);
    }
    menu_closed_for(&menu, &asked);
    window.destroy();
    unwarned();
}

/// The heights of the menu the sidebar opens next: as GTK made it, read
/// before the main loop's default-priority callbacks, in which GTK adds a
/// sectioned menu's separators (none if it was popped up by then); and as
/// it was first shown.
type Heights = (Option<i32>, Option<i32>);

/// Records the heights of the menu the sidebar opens next, shown without
/// a grab.
fn heights_of_next_menu(sidebar: &Sidebar) -> Rc<Cell<Heights>> {
    let heights = Rc::new(Cell::new((None, None)));
    let asked = Cell::new(false);
    sidebar.connect_setup_menu({
        let heights = heights.clone();
        move |sidebar, item| {
            if item.is_none() || asked.replace(true) {
                return;
            }
            let (sidebar, heights) = (sidebar.clone(), heights.clone());
            glib::idle_add_local_full(glib::Priority::HIGH, move || {
                let held = sidebar
                    .observe_children()
                    .iter::<glib::Object>()
                    .flatten()
                    .find_map(|child| child.downcast::<gtk::PopoverMenu>().ok());
                if let Some(menu) = held.filter(|menu| !menu.is_visible()) {
                    // Weston grants no grab a press did not ask for; the
                    // menu is shown without one.
                    menu.set_autohide(false);
                    heights.set((Some(menu.measure(gtk::Orientation::Vertical, -1).1), None));
                    let heights = heights.clone();
                    menu.connect_map(move |menu| {
                        let (made, _) = heights.get();
                        heights.set((made, Some(menu.measure(gtk::Orientation::Vertical, -1).1)));
                    });
                }
                glib::ControlFlow::Break
            });
        }
    });
    heights
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menu whose size it reads, as GTK lets any app (ci/owners.tsv)"
)]
fn menu_built_before_shown() {
    let (window, sidebar, model) = with_menu();
    let more = gio::Menu::new();
    more.append(Some("_Rename"), Some("app.rename"));
    model.append_section(None, &more);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let heights = heights_of_next_menu(&sidebar);
    secondary_click(&navigation_rows(&sidebar)[1]);
    let menu = shown_menu(&sidebar);
    let made = heights
        .get()
        .0
        .unwrap_or_else(|| panic!("the menu was popped up before GTK built it"));
    until_undrained("the menu measured with its separator", || {
        heights.get().1.is_some()
    });
    // Its separator was added after it was made -- the case --, and it was
    // shown with it added.
    let content = menu.measure(gtk::Orientation::Vertical, -1).1;
    assert!(made < content, "{made} {content}");
    assert_eq!(heights.get().1, Some(content));
    menu.popdown();
    window.destroy();
    unwarned();
}

fn menus_by_key() {
    let (window, sidebar, _model) = with_menu();
    let asked = asked_of(&sidebar);
    let rows = navigation_rows(&sidebar);
    // The Menu key and Shift+F10: the selected item's, under its row's
    // start.
    sidebar.set_selected(2);
    assert!(press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    assert_eq!(first_asked(&asked).as_deref(), Some("Music"));
    drained();
    let menu = shown_menu(&sidebar);
    let (_, pointed) = menu.pointing_to();
    let origin = rows[2]
        .compute_point(&sidebar, &gtk::graphene::Point::zero())
        .unwrap_or_else(|| panic!("the row is not in the sidebar"));
    assert_eq!(
        (f64::from(pointed.x()), f64::from(pointed.y())),
        (
            f64::from(origin.x()).floor(),
            (f64::from(origin.y()) + f64::from(rows[2].height())).floor()
        )
    );
    menu_closed_for(&menu, &asked);
    sidebar.set_direction(gtk::TextDirection::Rtl);
    assert!(press(
        &sidebar,
        gdk::Key::F10,
        gdk::ModifierType::SHIFT_MASK
    ));
    drained();
    let menu = shown_menu(&sidebar);
    let (_, pointed) = menu.pointing_to();
    let origin = rows[2]
        .compute_point(&sidebar, &gtk::graphene::Point::zero())
        .unwrap_or_else(|| panic!("the row is not in the sidebar"));
    assert_eq!(
        f64::from(pointed.x()),
        (f64::from(origin.x()) + f64::from(rows[2].width())).floor()
    );
    menu_closed_for(&menu, &asked);
    sidebar.set_direction(gtk::TextDirection::Ltr);
    // Without a selection, or with the selected item hidden, no key opens
    // one.
    sidebar.set_selected(gtk::INVALID_LIST_POSITION);
    assert!(press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    sidebar.set_selected(2);
    let (filter, query) = searching();
    sidebar.set_filter(Some(filter.upcast_ref::<gtk::Filter>()));
    searched_for(&filter, &query, "Doc");
    assert!(press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    sidebar.set_filter(None::<&gtk::Filter>);
    assert_eq!(asked.take(), MenuSetUps::new());
    drained();
    assert!(menu::shown(&sidebar).is_none());
    // In page mode, the keys open the focused row's menu, and none where
    // the focus is elsewhere.
    sidebar.set_mode(SidebarMode::Page);
    assert!(page_rows(&sidebar)[1].grab_focus());
    assert!(press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    assert_eq!(first_asked(&asked).as_deref(), Some("Documents"));
    drained();
    menu_closed_for(&shown_menu(&sidebar), &asked);
    let outside = labelled_button("Outside");
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    window.set_content(Some(&column));
    column.append(&outside);
    column.append(&sidebar);
    drained();
    assert!(outside.grab_focus());
    assert!(press(&sidebar, gdk::Key::Menu, gdk::ModifierType::empty()));
    assert_eq!(asked.take(), MenuSetUps::new());
    window.destroy();
    unwarned();
}

fn modes_at_run_time() {
    let sidebar = places();
    let window = in_window(&PROGRAM, &sidebar, 400, 500);
    let said_changes = Rc::new(Cell::new(0));
    sidebar.connect_mode_notify({
        let said_changes = said_changes.clone();
        move |_| said_changes.set(said_changes.get() + 1)
    });
    let activated = Rc::new(RefCell::new(Vec::new()));
    sidebar.connect_activated({
        let activated = activated.clone();
        move |_, index| activated.borrow_mut().push(index)
    });
    assert_eq!(sidebar.mode(), SidebarMode::Sidebar);
    sidebar.set_mode(SidebarMode::Sidebar);
    assert_eq!(said_changes.get(), 0);
    // The sidebar's headers: the first section's title, a separator before
    // the untitled one; a title given later is drawn.
    let header_of = |index: usize| {
        navigation_rows(&sidebar)[index]
            .header()
            .unwrap_or_else(|| panic!("no header over row {index}"))
    };
    assert!(header_of(0).has_css_class("first"));
    assert!(!header_of(3).has_css_class("first"));
    assert_eq!(widgets_named(&header_of(3), "GtkSeparator").len(), 1);
    assert_eq!(navigation_rows(&sidebar)[1].header(), None);
    let devices = sidebar.section(1).unwrap_or_else(|| panic!("no devices"));
    devices.set_title(Some("Devices"));
    devices.set_title(Some("Devices"));
    drained();
    assert_eq!(widgets_named(&header_of(3), "GtkLabel").len(), 1);
    devices.set_title(None::<&str>);
    sidebar.set_selected(3);
    // The page: a group per section, the rows action rows.
    sidebar.set_mode(SidebarMode::Page);
    assert_eq!(said_changes.get(), 1);
    assert!(sidebar.has_css_class("page"));
    assert!(!navigation_list(&sidebar).is_drawable());
    assert_eq!(navigation_rows(&sidebar).len(), 0);
    let rows = page_rows(&sidebar);
    assert_eq!(
        rows.iter()
            .map(|row| row.title().to_string())
            .collect::<Vec<_>>(),
        ["Home", "Documents", "Music", "Trash", "Network"]
    );
    // No selection drawn; activation selects.
    assert!(WidgetExt::activate(&rows[1]));
    assert_eq!((activated.take(), sidebar.selected()), (vec![1], 1));
    let lists: Vec<gtk::ListBox> = rows
        .iter()
        .filter_map(|row| row.parent().and_downcast::<gtk::ListBox>())
        .collect();
    assert!(
        lists
            .iter()
            .all(|list| list.selection_mode() == gtk::SelectionMode::None)
    );
    assert!(press(&lists[3], gdk::Key::Home, gdk::ModifierType::empty()));
    assert!(press(&window, gdk::Key::Return, gdk::ModifierType::empty()));
    assert_eq!(activated.take(), vec![3]);
    // A section's title is the group's, as text: the group reads markup,
    // and an ampersand unescaped would be warned of.
    let places = sidebar.section(0).unwrap_or_else(|| panic!("no places"));
    places.set_title(Some("Places & Things"));
    let titles = || -> Vec<String> {
        page_groups(&sidebar)
            .iter()
            .filter(|group| group.is_visible())
            .map(|group| group.title().to_string())
            .collect()
    };
    assert_eq!(titles(), ["Places & Things", ""]);
    // Sections added and taken out in page mode.
    let more = SidebarSection::new();
    more.set_title(Some("More"));
    more.append(&SidebarItem::new("Other"));
    sidebar.append(&more);
    assert_eq!(titles(), ["Places & Things", "", "More"]);
    sidebar.remove(&more);
    assert_eq!(titles(), ["Places & Things", ""]);
    // Back to a sidebar: the selection kept and drawn.
    sidebar.set_mode(SidebarMode::Sidebar);
    assert_eq!(said_changes.get(), 2);
    assert!(!sidebar.has_css_class("page"));
    let rows = navigation_rows(&sidebar);
    assert_eq!(
        navigation_list(&sidebar).selected_row().as_ref(),
        Some(&rows[3])
    );
    sidebar.append(&more);
    assert_eq!(navigation_rows(&sidebar).len(), 6);
    // The mode a navigation split view binds: a page while it is
    // collapsed.
    window.destroy();
    let (window, bound) = split(false, 1024, 600);
    assert_eq!(bound.mode(), SidebarMode::Sidebar);
    let view = widgets_named(window.upcast_ref(), "AdwNavigationSplitView")
        .into_iter()
        .next()
        .and_downcast::<adw::NavigationSplitView>()
        .unwrap_or_else(|| panic!("no split view"));
    view.set_collapsed(true);
    assert_eq!(bound.mode(), SidebarMode::Page);
    view.set_collapsed(false);
    assert_eq!(bound.mode(), SidebarMode::Sidebar);
    window.destroy();
    unwarned();
}

fn focus_given() {
    let sidebar = places();
    let window = in_window(&PROGRAM, &sidebar, 400, 500);
    let rows = navigation_rows(&sidebar);
    // The selected row, or the first.
    sidebar.set_selected(2);
    let focused =
        |widget: &gtk::Widget| gtk::prelude::RootExt::focus(&window).as_ref() == Some(widget);
    assert!(sidebar.grab_focus());
    assert!(focused(rows[2].upcast_ref()));
    sidebar.set_selected(gtk::INVALID_LIST_POSITION);
    assert!(sidebar.grab_focus());
    assert!(focused(rows[0].upcast_ref()));
    // In a page, the first row of the first group shown.
    sidebar.set_mode(SidebarMode::Page);
    let filter = gtk::CustomFilter::new(|object| {
        object
            .downcast_ref::<SidebarItem>()
            .and_then(SidebarItem::title)
            .is_some_and(|title| title == "Network")
    });
    sidebar.set_filter(Some(filter.upcast_ref::<gtk::Filter>()));
    assert!(sidebar.grab_focus());
    let network = page_rows(&sidebar)
        .into_iter()
        .find(|row| row.title() == "Network")
        .unwrap_or_else(|| panic!("no network row"));
    assert!(focused(network.upcast_ref()));
    // The placeholder where it is shown.
    let placeholder = labelled_button("Clear the Search");
    sidebar.set_placeholder(Some(placeholder.upcast_ref::<gtk::Widget>()));
    let none = gtk::CustomFilter::new(|_| false);
    sidebar.set_filter(Some(none.upcast_ref::<gtk::Filter>()));
    assert!(sidebar.grab_focus());
    assert!(focused(placeholder.upcast_ref()));
    window.destroy();
    // An empty sidebar takes none.
    let empty = Sidebar::new();
    let window = in_window(&PROGRAM, &empty, 200, 200);
    assert!(!empty.grab_focus());
    window.destroy();
    unwarned();
}

fn tree_and_names() {
    let (window, sidebar) = split(false, 1024, 600);
    sidebar.set_menu_model(Some(gio::Menu::new().upcast_ref::<gio::MenuModel>()));
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("sidebar-split", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(tree.contains("List GtkListBox"), "{tree}");
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    // Each row is named by its title and described by its subtitle.
    let documents = &navigation_rows(&sidebar)[1];
    assert!(gtk::test_accessible_has_relation(
        documents,
        gtk::AccessibleRelation::LabelledBy
    ));
    assert!(gtk::test_accessible_has_relation(
        documents,
        gtk::AccessibleRelation::DescribedBy
    ));
    window.destroy();
    let (window, sidebar) = split(true, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    assert_eq!(sidebar.mode(), SidebarMode::Page);
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("sidebar-page", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    window.destroy();
    unwarned();
}

fn beside_content() {
    let (window, _sidebar) = split(false, 1024, 600);
    held_to(&window, "split", "window.png");
    window.destroy();
    unwarned();
}

fn smallest_page() {
    let (window, sidebar) = split(true, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    assert_eq!(sidebar.mode(), SidebarMode::Page);
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    held_to(&window, "page", "window.png");
    window.destroy();
    unwarned();
}

/// The split view and the page drawn, each held to its golden `name`.
fn both_drawn(name: &str) {
    let (window, _sidebar) = split(false, 1024, 600);
    held_to(&window, "split", name);
    window.destroy();
    let (window, _sidebar) = split(true, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    held_to(&window, "page", name);
    window.destroy();
}

fn dark_style() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    both_drawn("dark.png");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    unwarned();
}

fn high_contrast_style() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    both_drawn("high-contrast.png");
    settings.reset("high-contrast");
    drained();
    unwarned();
}

/// A button labelled `text`, untranslated: the tests read no catalogue.
fn labelled_button(text: &'static str) -> gtk::Button {
    let button = gtk::Button::new();
    label::set_button(&button, Label::new(text), |message| {
        message.identifier.to_owned()
    });
    button
}
