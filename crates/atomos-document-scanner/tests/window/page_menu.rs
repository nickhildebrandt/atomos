// SPDX-License-Identifier: GPL-3.0-or-later

//! A page's context menu (the rulebook, R23.18): opened by a secondary
//! click and by a touch held on a page, which select that page first, and
//! by the menu key, Shift+F10 and its action on the page selected; held by
//! the pages' host and found there as the kit finds it; its items in
//! order, its crop submenu the crop menu's own choices, and its edits made
//! on the page it was opened for.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_document_scanner::page_view::PageView;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::pixels::Rotation;

use super::editing::with_pages;
use super::service::{ScanService, Script, Shade};
use super::{act, descendants, drained, page_list, page_views, pressed, said, select, selected};

/// The tests of this module.
pub(crate) fn page_menu_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_secondary_click_on_a_page_selects_it_and_opens_its_menu",
            clicked_open,
        ),
        Test::new(
            "an_edit_chosen_in_a_page_s_menu_acts_on_that_page",
            chosen_edits,
        ),
        Test::new(
            "a_touch_held_on_a_page_selects_it_and_opens_its_menu",
            held_open,
        ),
        Test::new(
            "the_menu_key_and_shift_f10_open_the_menu_of_the_page_selected",
            keyed_open,
        ),
        Test::new(
            "a_press_on_a_page_view_in_no_window_opens_no_menu",
            pressed_astray,
        ),
    ]
}

/// The labels and actions of a page's menu, group by group; the crop's
/// item is a submenu, of no action.
const OFFERED: [&[(&str, &str)]; 3] = [
    &[
        ("Rotate _Left", "win.rotate-left"),
        ("Rotate _Right", "win.rotate-right"),
        ("_Crop", ""),
    ],
    &[
        ("_Move Left", "win.move-left"),
        ("Move Ri_ght", "win.move-right"),
    ],
    &[("_Delete", "win.delete-page")],
];

/// The host of `window`'s page menu: the box of the pages and their
/// action bar, which presents the menu as it is allocated.
#[track_caller]
pub(crate) fn menu_host(window: &Window) -> gtk::Box {
    descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.buildable_id().as_deref() == Some("menu_host"))
        .find_map(|widget| widget.downcast::<gtk::Box>().ok())
        .unwrap_or_else(|| panic!("no host of the pages' menu"))
}

/// The page menu `window` shows, found in its host as the kit finds it
/// (`atomos_desktop_kit::menu::shown`).
#[track_caller]
fn shown_page_menu(window: &Window) -> gtk::PopoverMenu {
    atomos_desktop_kit::menu::shown(&menu_host(window))
        .unwrap_or_else(|| panic!("no page menu shown"))
}

/// Closes `menu`, and holds that it is shown no more and taken away.
#[track_caller]
fn page_menu_closed(window: &Window, menu: &gtk::PopoverMenu) {
    menu.popdown();
    drained();
    assert!(atomos_desktop_kit::menu::shown(&menu_host(window)).is_none());
    assert!(menu.parent().is_none(), "the closed menu is taken away");
}

/// The controller of type `T` of `view`.
#[track_caller]
fn page_gesture<T: IsA<gtk::EventController> + IsA<glib::Object>>(view: &PageView) -> T {
    view.observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .find_map(|controller| controller.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("a page view has no {}", T::static_type().name()))
}

/// The view of the page at `index` of `window`'s list, once it is drawn.
#[track_caller]
fn page_view_at(window: &Window, index: usize) -> PageView {
    let view = page_views(window)
        .get(index)
        .cloned()
        .unwrap_or_else(|| panic!("no page view {index}"));
    assert_eq!(view.item(), window.items().get(index).cloned());
    view
}

/// The label and the action of each item of each group of `model`, an
/// item of no action, as a submenu is, with an empty one.
fn offered_rows(model: &gio::MenuModel) -> Vec<Vec<(String, String)>> {
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .map(|index| {
                    let attribute_of = |name: &str| {
                        group
                            .item_attribute_value(index, name, Some(glib::VariantTy::STRING))
                            .and_then(|value| value.get::<String>())
                            .unwrap_or_default()
                    };
                    (
                        attribute_of(gio::MENU_ATTRIBUTE_LABEL),
                        attribute_of(gio::MENU_ATTRIBUTE_ACTION),
                    )
                })
                .collect()
        })
        .collect()
}

/// [`OFFERED`], as [`offered_rows`] reads a menu.
fn offered_expected() -> Vec<Vec<(String, String)>> {
    OFFERED
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|(label, action)| ((*label).to_owned(), (*action).to_owned()))
                .collect()
        })
        .collect()
}

/// The groups of `model`.
fn model_groups(model: &gio::MenuModel) -> Vec<gio::MenuModel> {
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .collect()
}

/// Holds that `menu` shows a page's menu: its items in order, and its
/// crop submenu the very groups of `window`'s crop menu.
#[track_caller]
fn page_menu_offered(window: &Window, menu: &gtk::PopoverMenu) {
    let model = menu
        .menu_model()
        .unwrap_or_else(|| panic!("the page menu has no model"));
    assert_eq!(offered_rows(&model), offered_expected());
    let submenu = model
        .item_link(0, gio::MENU_LINK_SECTION)
        .and_then(|group| group.item_link(2, gio::MENU_LINK_SUBMENU))
        .unwrap_or_else(|| panic!("no crop submenu"));
    let crop = descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.buildable_id().as_deref() == Some("crop_button"))
        .find_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no crop menu"));
    assert_eq!(model_groups(&crop).len(), 2);
    assert_eq!(model_groups(&submenu), model_groups(&crop));
}

/// Activates `action` through `menu`, as its item does.
#[track_caller]
fn chosen_in(menu: &gtk::PopoverMenu, action: &str) {
    WidgetExt::activate_action(menu, action, None)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// A secondary click on the second page, the first selected, selects the
/// second and opens its menu there, of the page's edits in order.
fn clicked_open() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    select(&window, 0);
    let click: gtk::GestureClick = page_gesture(&page_view_at(&window, 1));
    assert_eq!(click.button(), gtk::gdk::BUTTON_SECONDARY);
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    drained();
    assert_eq!(selected(&window), 1);
    let menu = shown_page_menu(&window);
    assert!(menu.is_visible());
    page_menu_offered(&window, &menu);
    page_menu_closed(&window, &menu);
    // Another page selected meanwhile -- a scan's new page -- takes the
    // menu away: its edits would act on that page.
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    drained();
    let menu = shown_page_menu(&window);
    select(&window, 0);
    drained();
    assert!(atomos_desktop_kit::menu::shown(&menu_host(&window)).is_none());
    assert!(menu.parent().is_none(), "the menu is taken away");
    window.destroy();
}

/// The second page's menu, opened by a secondary click, turns that page
/// and moves it left, the first page left as it was; Delete deletes it.
fn chosen_edits() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    let original = window.pages();
    select(&window, 0);
    let click: gtk::GestureClick = page_gesture(&page_view_at(&window, 1));
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    drained();
    let menu = shown_page_menu(&window);
    chosen_in(&menu, "win.rotate-right");
    let turned = window.pages();
    assert_eq!(turned[0], original[0]);
    assert_eq!(turned[1].rotation(), Rotation::Right);
    chosen_in(&menu, "win.move-left");
    assert_eq!(window.pages(), [turned[1].clone(), turned[0].clone()]);
    assert_eq!(selected(&window), 0);
    // The moved page selected anew took the menu away: its own again.
    assert!(menu.parent().is_none(), "the menu outlives the move");
    let click: gtk::GestureClick = page_gesture(&page_view_at(&window, 0));
    click.emit_by_name::<()>("pressed", &[&1_i32, &20.0_f64, &30.0_f64]);
    drained();
    let menu = shown_page_menu(&window);
    chosen_in(&menu, "win.delete-page");
    assert_eq!(window.pages(), [original[0].clone()]);
    page_menu_closed(&window, &menu);
    window.destroy();
}

/// A touch held on the second page, the first selected, selects the
/// second and opens its menu there; the hold is a touch's alone.
fn held_open() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    select(&window, 0);
    let hold: gtk::GestureLongPress = page_gesture(&page_view_at(&window, 1));
    assert!(hold.is_touch_only());
    hold.emit_by_name::<()>("pressed", &[&20.0_f64, &30.0_f64]);
    drained();
    assert_eq!(selected(&window), 1);
    let menu = shown_page_menu(&window);
    page_menu_offered(&window, &menu);
    page_menu_closed(&window, &menu);
    window.destroy();
}

/// Where the list has the focus, the menu key and Shift+F10 open the menu
/// of the page selected, which stays selected; so does the action they
/// name, and an edit chosen in it acts on that page.
fn keyed_open() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    let original = window.pages();
    select(&window, 1);
    assert!(page_list(&window).grab_focus());
    for key in ["Menu", "<Shift>F10"] {
        assert!(pressed(&window, key), "{key}");
        let menu = shown_page_menu(&window);
        page_menu_offered(&window, &menu);
        assert_eq!(selected(&window), 1, "{key}");
        page_menu_closed(&window, &menu);
    }
    act(&window, "win.page-menu", None);
    let menu = shown_page_menu(&window);
    chosen_in(&menu, "win.rotate-left");
    assert_eq!(window.pages()[1].rotation(), Rotation::Left);
    assert_eq!(window.pages()[0], original[0]);
    page_menu_closed(&window, &menu);
    window.destroy();
}

/// A secondary click and a touch held on a page view in no window -- one
/// the list's factory set up and never showed -- select nothing and open
/// no menu.
fn pressed_astray() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    select(&window, 0);
    let factory = page_list(&window)
        .factory()
        .and_downcast::<gtk::SignalListItemFactory>()
        .unwrap_or_else(|| panic!("the pages are made by signals"));
    let item = glib::Object::new::<gtk::ListItem>();
    factory.emit_by_name::<()>("setup", &[&item]);
    let view = item
        .child()
        .and_downcast::<PageView>()
        .unwrap_or_else(|| panic!("the factory sets a page view up"));
    page_gesture::<gtk::GestureClick>(&view)
        .emit_by_name::<()>("pressed", &[&1_i32, &5.0_f64, &5.0_f64]);
    page_gesture::<gtk::GestureLongPress>(&view)
        .emit_by_name::<()>("pressed", &[&5.0_f64, &5.0_f64]);
    drained();
    assert_eq!(selected(&window), 0);
    assert!(atomos_desktop_kit::menu::shown(&menu_host(&window)).is_none());
    window.destroy();
}
