// SPDX-License-Identifier: Apache-2.0

//! The primary menu's standard group (the desktop's rulebook, R23.2): the
//! last group of every app's primary menu -- Preferences where the app has
//! any, Keyboard Shortcuts, Help, About `<App>` -- added by the kit to every
//! window the app opens, so that its order and wording cannot drift. An
//! app's template holds the groups before it. The kit names every primary
//! menu button's inner toggle for a screen reader there too, as the window
//! is realized ([`crate::accessible`]), so that no app has to; a primary
//! button added later is named by the app through
//! [`crate::accessible::name_toggle`].
//!
//! A context menu is the kit's too ([`context`], opened by [`open`] once
//! GTK has built its content): a `GtkPopoverMenu`
//! without an arrow, at the start of the point it opens at, taken away
//! once closed, held by a [`Host`]. GTK sizes a popover to its content
//! only when the widget holding it presents it as that widget is
//! allocated (`gtk_popover_present`), which every widget with a layout
//! manager does (`gtklayoutmanager.c`, `allocate_native_children`), and
//! a menu's content grows after it is first shown: GTK's menu section
//! boxes add their separators in an idle callback
//! (`gtkmenusectionbox.c`, `gtk_menu_section_box_schedule_separator_sync`),
//! and an item hidden while its action is disabled comes and goes as
//! the action's state is read. A list, grid or column view allocates
//! itself (`GtkListBase`) and presents no popover: a menu it held kept the
//! height of its first showing, its last item cut and its lower margin
//! gone (2026-12-26, Files's menus). GNOME Files holds its menus the same
//! way, by its view, an `AdwBin` (Nautilus 48, `nautilus-files-view.c`).

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_gettext::Message;

use crate::program::Program;
use crate::{label, translation, widgets};

/// The window's action that runs an action an app offers on the file a
/// window shows (decision 0329): a menu's item names it with the app's
/// desktop file ID as its target. Its items are the apps' words, without
/// access keys, and stand in a group of their own, the rest under one
/// submenu (the rulebook, R23.2 and R23.17).
pub const FILE_ACTION: &str = "win.file-action";

/// The action of the standard group's last item, which no other group
/// has: a menu that ends with it is complete.
const ABOUT: &str = "app.about";

/// The standard group of `program`'s primary menu, in the user's language.
#[must_use]
pub fn standard(program: &Program) -> gio::Menu {
    let group = gio::Menu::new();
    let translate = |message: Message| translation::message(program.domain, &message);
    if program.preferences.is_some() {
        label::append_entry(
            &group,
            translation::MENU_PREFERENCES,
            "app.preferences",
            translate,
        );
    }
    label::append_entry(
        &group,
        translation::MENU_SHORTCUTS,
        "app.shortcuts",
        translate,
    );
    label::append_entry(&group, translation::MENU_HELP, "app.help", translate);
    label::append_entry(&group, program.about, ABOUT, translate);
    group
}

/// The button of `window`'s primary menu: the menu button marked
/// `primary`, which F10 opens, and not a tab overview's own.
#[must_use]
pub fn primary(window: &impl IsA<gtk::Widget>) -> Option<gtk::MenuButton> {
    widgets::find(window, |button: &gtk::MenuButton| {
        button.is_primary() && !in_tab_overview(button)
    })
}

/// The menu `button` shows: its own menu model, or the model of the
/// popover menu it shows, which an app makes itself where the menu draws
/// a row of its own (the view row, R23.2) in the place the model names.
#[must_use]
pub fn model(button: &gtk::MenuButton) -> Option<gio::MenuModel> {
    button.menu_model().or_else(|| {
        button
            .popover()
            .and_downcast::<gtk::PopoverMenu>()
            .and_then(|popover| popover.menu_model())
    })
}

/// Whether `button` is a tab overview's own, in the overview's bars
/// rather than in the content it shows when closed (`AdwTabOverview`
/// makes its secondary menu's button `primary`).
#[must_use]
pub fn in_tab_overview(button: &gtk::MenuButton) -> bool {
    button
        .ancestor(adw::TabOverview::static_type())
        .and_downcast::<adw::TabOverview>()
        .is_some_and(|overview| {
            overview
                .child()
                .is_none_or(|content| !button.is_ancestor(&content))
        })
}

/// Adds the standard group to the menu of `window`'s primary menu button,
/// once: a menu that already ends with it is left as it is, and a window
/// without a primary menu has nothing to add to. The inner toggle of each
/// view's primary menu button is named by its button, which a screen
/// reader reaches first. A tab overview's primary menu button, which
/// libadwaita gives no words and shows where an app gives the overview a
/// menu, is named with its toggle by the window's primary menu button,
/// whose menu it opens.
pub fn complete(window: &impl IsA<gtk::Widget>, program: &Program) {
    let primary = primary(window);
    for button in widgets::every(window, gtk::MenuButton::is_primary) {
        match primary.as_ref().filter(|_| in_tab_overview(&button)) {
            Some(named) => crate::accessible::name_as(&button, named),
            None => crate::accessible::name_toggle(&button),
        }
    }
    let Some(button) = primary else {
        return;
    };
    let Some(menu) = model(&button).and_downcast::<gio::Menu>() else {
        return;
    };
    if !ends_with_about(&menu) {
        menu.append_section(None, &standard(program));
    }
}

/// Whether the last group of `menu` ends with About.
fn ends_with_about(menu: &gio::Menu) -> bool {
    let Some(group) = last(menu).and_then(|index| menu.item_link(index, gio::MENU_LINK_SECTION))
    else {
        return false;
    };
    last(&group)
        .and_then(|end| group.item_attribute_value(end, gio::MENU_ATTRIBUTE_ACTION, None))
        .and_then(|action| action.get::<String>())
        .is_some_and(|action| action == ABOUT)
}

/// A widget that holds context menus: one whose layout manager presents
/// the popovers it holds each time it is allocated, so that a menu takes
/// the size of its content as that grows -- an `AdwBin` (`GtkBinLayout`)
/// or a `GtkBox` (`GtkBoxLayout`), or a subclass of one that keeps its
/// layout manager, upcast to it, and the kit's sidebar (`GtkBinLayout`),
/// which holds its items' menus. A list, grid or column view is none, and
/// the kit makes no other one. A menu shows an item's key from the keys
/// bound on its host and the widgets around it, so a view's own keys for
/// the actions its menu offers are bound on the host, not on the view.
pub trait Host: IsA<gtk::Widget> + sealed::Sealed {}

impl Host for adw::Bin {}

impl Host for gtk::Box {}

impl Host for crate::sidebar::Sidebar {}

/// What only the kit makes a [`Host`] of.
mod sealed {
    /// A widget type the kit knows presents its popovers.
    pub trait Sealed {}

    impl Sealed for adw::Bin {}

    impl Sealed for gtk::Box {}

    impl Sealed for crate::sidebar::Sidebar {}
}

/// The context menu of `model` for `owner`, held by `host`: pointing at
/// the point `at` of `owner`, or at the whole of `owner` where no point is
/// given, without an arrow and at that point's start. The caller opens it
/// with [`open`]. Where `owner` is not in `host`'s window, the menu points
/// at `host`.
///
/// As the menu closes, the focus goes back to the widget that had it
/// before, or, where none had it, to `owner` where `owner` takes it: GTK
/// would give it to the nearest of the menu's ancestors that takes it
/// (`gtkwindow.c`, `maybe_unset_focus_and_default`), and a host takes
/// none -- the window's first widget would have it then, as it does where
/// neither had it nor `owner` takes it. A menu never opened stays with
/// `host` until `host` is destroyed or [`close`]s its menus.
///
/// The menu is taken away from `host` once it has closed -- in an idle
/// callback after, since the item chosen runs its action through the
/// menu's place among the widgets once the menu has closed -- or as
/// `host` is destroyed, whichever comes first: GTK leaves a popover a
/// parent that is gone where the parent is finalized still holding it.
#[must_use]
pub fn context(
    host: &impl Host,
    owner: &impl IsA<gtk::Widget>,
    model: &impl IsA<gio::MenuModel>,
    at: Option<(f64, f64)>,
) -> gtk::PopoverMenu {
    let menu = gtk::PopoverMenu::from_model(Some(model));
    menu.set_parent(host);
    menu.set_has_arrow(false);
    menu.set_halign(gtk::Align::Start);
    menu.set_pointing_to(pointed(host, owner, at).as_ref());
    // The handler that takes the menu away with its host, while the host
    // has it: a host destroyed lets go of its handlers itself.
    let watched: Rc<Cell<Option<glib::SignalHandlerId>>> = Rc::default();
    watched.set(Some(host.connect_destroy(glib::clone!(
        #[weak]
        menu,
        #[strong]
        watched,
        move |_| {
            watched.take();
            menu.unparent();
        }
    ))));
    let host = host.upcast_ref::<gtk::Widget>().downgrade();
    let before = owner
        .root()
        .and_then(|root| root.focus())
        .unwrap_or_else(|| owner.clone().upcast())
        .downgrade();
    menu.connect_closed(move |menu| {
        let focused = menu
            .root()
            .and_then(|root| root.focus())
            .is_none_or(|focus| focus.is_ancestor(menu));
        if focused && let Some(before) = before.upgrade() {
            before.grab_focus();
        }
        let (menu, host, watched) = (menu.clone(), host.clone(), watched.clone());
        glib::idle_add_local_once(move || {
            if let Some(handler) = watched.take()
                && let Some(host) = host.upgrade()
            {
                host.disconnect(handler);
            }
            if menu.parent().is_some() {
                menu.unparent();
            }
        });
    });
    menu
}

/// Opens the context menu `menu` once GTK has built its content: after its
/// menu section boxes have added their separators, in a callback they
/// queue at the main loop's default priority (`gtkmenusectionbox.c:176`,
/// `g_idle_add_full (G_PRIORITY_DEFAULT, ...)` in
/// `gtk_menu_section_box_schedule_separator_sync`), which GLib runs before
/// the default-idle one the menu opens in. GTK sizes a popover as it is
/// shown, and a growth after that can be lost: where the popover's own
/// surface lays it out before its holder presents it again, GTK allocates
/// it at the size it was shown with and presents it no more
/// (`gtkpopover.c`, `gtk_popover_native_layout` and
/// `gtk_popover_present`). Files's menu under QEMU, opened at once, was
/// shown without its separators and kept so (2026-12-26). A menu taken
/// away before then is not opened; one whose host shows another menu by
/// then -- asked for twice before either opened -- is closed instead, and
/// taken away as a closed one is.
pub fn open(menu: &gtk::PopoverMenu) {
    glib::idle_add_local_once(glib::clone!(
        #[weak]
        menu,
        move || {
            let Some(host) = menu.parent() else {
                return;
            };
            if shown_by(&host).is_some() {
                menu.emit_by_name::<()>("closed", &[]);
            } else {
                menu.popup();
            }
        }
    ));
}

/// The context menu `host` shows, if it shows one.
#[must_use]
pub fn shown(host: &impl Host) -> Option<gtk::PopoverMenu> {
    shown_by(host.upcast_ref())
}

/// Closes the menu `host` shows, and takes away one about to open or
/// closed and not yet taken away, each told it closed: what a host does
/// as what its menus are for goes away.
pub fn close(host: &impl Host) {
    for menu in held_by(host.upcast_ref()) {
        if menu.is_visible() {
            menu.popdown();
        } else {
            menu.emit_by_name::<()>("closed", &[]);
            menu.unparent();
        }
    }
}

/// The menu among `host`'s children that is shown.
fn shown_by(host: &gtk::Widget) -> Option<gtk::PopoverMenu> {
    held_by(host).into_iter().find(WidgetExt::is_visible)
}

/// The menus among `host`'s children.
fn held_by(host: &gtk::Widget) -> Vec<gtk::PopoverMenu> {
    let mut menus = Vec::new();
    let mut child = host.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        menus.extend(widget.downcast::<gtk::PopoverMenu>().ok());
    }
    menus
}

/// The rectangle of `host` a context menu points at: the pixel the point
/// `at` of `owner` lies in, or the whole of `owner`; `None` where `owner`
/// is not in `host`'s window.
fn pointed(
    host: &impl IsA<gtk::Widget>,
    owner: &impl IsA<gtk::Widget>,
    at: Option<(f64, f64)>,
) -> Option<gtk::gdk::Rectangle> {
    match at {
        Some((x, y)) => owner
            .compute_point(host, &gtk::graphene::Point::new(narrowed(x), narrowed(y)))
            .map(|point| gtk::gdk::Rectangle::new(pixel(point.x()), pixel(point.y()), 1, 1)),
        None => owner.compute_bounds(host).map(|bounds| {
            let (left, top) = (pixel(bounds.x()), pixel(bounds.y()));
            gtk::gdk::Rectangle::new(
                left,
                top,
                pixel(bounds.x() + bounds.width()) - left,
                pixel(bounds.y() + bounds.height()) - top,
            )
        }),
    }
}

/// A coordinate in a window, as graphene counts it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coordinate within a window is far inside a single's range"
)]
fn narrowed(coordinate: f64) -> f32 {
    coordinate as f32
}

/// The pixel a coordinate in a window lies in.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coordinate within a window is far inside an integer's range"
)]
fn pixel(coordinate: f32) -> i32 {
    coordinate.floor() as i32
}

/// The index of `model`'s last item, where it has one. GIO counts items in
/// an `i32` and reads an index below zero as memory before the list.
fn last(model: &impl IsA<gio::MenuModel>) -> Option<i32> {
    let items = model.n_items();
    (items > 0).then(|| items - 1)
}

/// An entry of a menu's section that names a thing, not a command: an
/// action another app declares on a file, in that app's own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named<'a> {
    /// Its label, as the menu shows it.
    pub label: &'a str,
    /// The target the menu's action is run with.
    pub target: &'a str,
    /// The icon it names, if any.
    pub icon: Option<&'a str>,
}

/// A menu's section of `shown`, each running the window's or
/// application's action `detailed` with its target, and `more` -- its
/// label, the app's own translated command, and its entries -- under a
/// submenu.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the actions other apps declare on a file, in those apps' own words, and the submenu's label the app hands it, its own translated command (ci/owners.tsv)"
)]
pub fn named(
    shown: &[Named<'_>],
    more: Option<(&str, Vec<Named<'_>>)>,
    detailed: &str,
) -> gio::Menu {
    let items = |entries: &[Named<'_>]| {
        let menu = gio::Menu::new();
        for entry in entries {
            let item = gio::MenuItem::new(Some(entry.label), None);
            item.set_action_and_target_value(Some(detailed), Some(&entry.target.to_variant()));
            if let Some(icon) = entry.icon {
                item.set_icon(&gio::ThemedIcon::new(icon));
            }
            menu.append_item(&item);
        }
        menu
    };
    let section = items(shown);
    if let Some((label, entries)) = more
        && !entries.is_empty()
    {
        section.append_submenu(Some(label), &items(&entries));
    }
    section
}

/// `menu` with `section` inserted after its item `after`: a copy, each of
/// its items whole, links and attributes.
#[must_use]
pub fn inserted(menu: &gio::MenuModel, after: i32, section: &gio::MenuModel) -> gio::MenuModel {
    let whole = gio::Menu::new();
    for index in 0..menu.n_items() {
        whole.append_item(&gio::MenuItem::from_model(menu, index));
        if index == after {
            whole.append_section(None, section);
        }
    }
    whole.upcast()
}

/// The labels of every item of `menu`, its sections and submenus: the
/// menu's own names, which no action another app declares may take.
#[must_use]
pub fn labels(menu: &gio::MenuModel) -> Vec<String> {
    let mut found = Vec::new();
    for index in 0..menu.n_items() {
        if let Some(label) = menu
            .item_attribute_value(
                index,
                gio::MENU_ATTRIBUTE_LABEL,
                Some(glib::VariantTy::STRING),
            )
            .and_then(|label| label.str().map(str::to_owned))
        {
            found.push(label);
        }
        let links = menu.iterate_item_links(index);
        while let Some((_, linked)) = links.next() {
            found.extend(labels(&linked));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use gio::prelude::*;

    use super::{Named, inserted, labels, named};

    /// An entry of `label`, targeting `target`.
    const fn entry<'a>(label: &'a str, target: &'a str, icon: Option<&'a str>) -> Named<'a> {
        Named {
            label,
            target,
            icon,
        }
    }

    /// The action and target of `menu`'s item `index`.
    fn run_by(menu: &gio::MenuModel, index: i32) -> (Option<String>, Option<String>) {
        let text = |attribute| {
            menu.item_attribute_value(index, attribute, None)
                .and_then(|value| value.str().map(str::to_owned))
        };
        (
            text(gio::MENU_ATTRIBUTE_ACTION),
            text(gio::MENU_ATTRIBUTE_TARGET),
        )
    }

    /// Verifies: R23.17. Technique: scenario (entries shown, more under a
    /// submenu, an empty more, an icon). Oracle: specification (decision
    /// 0329 point 3: the target the app, the rest under the submenu).
    #[test]
    fn a_section_of_named_entries_runs_each_with_its_target_and_the_rest_under_more() {
        let shown = [
            entry("A__b", "a.desktop", Some("edit-copy")),
            entry("Two", "two.desktop", None),
        ];
        let more = vec![entry("Four", "four.desktop", None)];
        let section: gio::MenuModel =
            named(&shown, Some(("More", more)), "win.file-action").upcast();
        assert_eq!(section.n_items(), 3);
        assert_eq!(
            run_by(&section, 0),
            (
                Some("win.file-action".to_owned()),
                Some("a.desktop".to_owned())
            )
        );
        let icon = section
            .item_attribute_value(0, gio::MENU_ATTRIBUTE_ICON, None)
            .and_then(|icon| gio::Icon::deserialize(&icon))
            .and_downcast::<gio::ThemedIcon>()
            .unwrap_or_else(|| panic!("no themed icon"));
        assert_eq!(
            icon.names().first().map(glib::GString::as_str),
            Some("edit-copy")
        );
        assert!(
            section
                .item_attribute_value(1, gio::MENU_ATTRIBUTE_ICON, None)
                .is_none()
        );
        assert_eq!(labels(&section), ["A__b", "Two", "More", "Four"]);
        let none: gio::MenuModel = named(&shown, Some(("More", Vec::new())), "win.x").upcast();
        assert_eq!(none.n_items(), 2);
        let bare: gio::MenuModel = named(&[], None, "win.x").upcast();
        assert_eq!(bare.n_items(), 0);
    }

    /// Verifies: R23.17. Technique: scenario (a section inserted after the
    /// first item, and after none). Oracle: specification (the menu's own
    /// items whole, the section after the first).
    #[test]
    fn a_menu_takes_a_section_after_its_item_and_keeps_its_own_whole() {
        let menu = gio::Menu::new();
        menu.append_item(&gio::MenuItem::from_model(
            &named(&[entry("_Open", "o", None)], None, "win.open").upcast::<gio::MenuModel>(),
            0,
        ));
        menu.append_section(None, &named(&[entry("_Copy", "c", None)], None, "win.copy"));
        let actions: gio::MenuModel =
            named(&[entry("Act", "x", None)], None, "win.file-action").upcast();
        let whole = inserted(menu.upcast_ref(), 0, &actions);
        assert_eq!(whole.n_items(), 3);
        assert_eq!(labels(&whole), ["_Open", "Act", "_Copy"]);
        assert_eq!(
            run_by(&whole, 0),
            (Some("win.open".to_owned()), Some("o".to_owned()))
        );
        assert!(whole.item_link(1, gio::MENU_LINK_SECTION).is_some());
        let untouched = inserted(menu.upcast_ref(), -1, &actions);
        assert_eq!(labels(&untouched), ["_Open", "_Copy"]);
    }
}
