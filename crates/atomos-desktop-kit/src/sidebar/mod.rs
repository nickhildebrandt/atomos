// SPDX-License-Identifier: Apache-2.0

//! A window's sidebar, in libadwaita 1.9's `AdwSidebar` shape, drawn of
//! libadwaita 1.7's widgets: libadwaita 1.9 (GNOME 50) brought the sidebar
//! every GNOME app now shares, so that no app's sidebar looks and behaves
//! slightly differently, and Debian 13 has libadwaita 1.7. The types, their
//! properties, methods and signals are `AdwSidebar`'s,
//! `AdwSidebarSection`'s, `AdwSidebarItem`'s and `AdwSidebarMode`'s, as far
//! as libadwaita 1.9 has them, so that a libadwaita that has them swaps one
//! for the other (the desktop's rulebook, R2.3).
//!
//! A [`Sidebar`] holds [`SidebarSection`]s, and each holds
//! [`SidebarItem`]s. In [`SidebarMode::Sidebar`] it is a navigation list
//! -- a `GtkListBox` with `.navigation-sidebar` -- a section's title a
//! header over its rows, an untitled section set off from the one before
//! by a separator, and one item selected; in [`SidebarMode::Page`], what a
//! collapsed `adw::NavigationSplitView` shows, a page of boxed lists, one
//! per section under its title, whose rows lead on and draw no selection.
//! The items are filtered by a [`gtk::Filter`] -- a section left without
//! items is hidden with them -- and a placeholder takes the list's place
//! where none is left; an item's context menu opens on a secondary click,
//! a long press, the Menu key and Shift+F10.
//!
//! What libadwaita 1.9's sidebar has that this one does not: dragging
//! content onto an item (`setup_drop_target`, `drop`, `drop-enter`,
//! `drop-value-loaded`, `drop-preload` and an item's
//! `drag-motion-activate`), an item's icon given as a paintable
//! (`icon-paintable`), and what libadwaita 1.10 added -- the sidebar's,
//! a section's and an item's `prefix` and `suffix` widgets beside the ones
//! an item has. No app of the desktop needs them yet.

mod imp;
mod item;
mod listing;
mod mode;
mod page_row;
mod row;
mod section;

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gdk, graphene};

use page_row::PageRow;
use row::Row;

pub use item::SidebarItem;
pub use mode::SidebarMode;
pub use section::SidebarSection;

glib::wrapper! {
    /// An adaptive sidebar, `AdwSidebar`'s stand-in: [`SidebarSection`]s of
    /// [`SidebarItem`]s, none or one of them selected, drawn as a sidebar or
    /// as a page of boxed lists as its [`mode`](Self::mode) says.
    ///
    /// Its properties are `AdwSidebar`'s: `sections` and `items`, the
    /// sections and every item in order (`items` a [`gtk::SelectionModel`]
    /// that tracks and changes the selection, and whose sections are the
    /// sidebar's); `selected`, the selected item's index or
    /// [`gtk::INVALID_LIST_POSITION`]; `selected-item`; `mode`; `filter`,
    /// which hides the items it rejects; `placeholder`, shown where no item
    /// is; and `menu-model`, an item's context menu, which its section's
    /// takes the place of. The first item added to an empty sidebar is
    /// selected; a selected item taken out leaves none selected; a filter
    /// that hides the selected item keeps it selected. In page mode the
    /// selection is kept, not drawn, for when the sidebar is a sidebar
    /// again.
    ///
    /// Its signals: `activated`, with the index of the item activated --
    /// clicked, or Enter or Space on it -- which is what an app switches
    /// its content by; and `setup-menu`, with the item whose context menu
    /// is about to open, so that the app can point its menu's actions at
    /// it, and with none once the menu has closed.
    pub struct Sidebar(ObjectSubclass<imp::Sidebar>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for Sidebar {
    fn default() -> Self {
        Self::new()
    }
}

impl Sidebar {
    /// A new sidebar, without sections.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Adds `section` after the last.
    pub fn append(&self, section: &SidebarSection) {
        self.insert(section, -1);
    }

    /// Adds `section` before the first.
    pub fn prepend(&self, section: &SidebarSection) {
        self.insert(section, 0);
    }

    /// Adds `section` at `position`; after the last where `position` is
    /// negative or past the end. A section already in a sidebar is not
    /// added.
    pub fn insert(&self, section: &SidebarSection, position: i32) {
        if section.sidebar().is_some() {
            return;
        }
        let imp = self.imp();
        let position = insertion(position, imp.sections.n_items());
        section.joined(Some(self));
        // The sections first: an item's index counts the items of the
        // sections before its own, and is asked as soon as the items
        // change.
        imp.sections.insert(position, section);
        imp.items.models().insert(position, &section.items());
    }

    /// Takes `section` out of the sidebar.
    pub fn remove(&self, section: &SidebarSection) {
        let imp = self.imp();
        let Some(position) = imp.sections.find(section) else {
            return;
        };
        imp.sections.remove(position);
        imp.items.models().remove(position);
        section.joined(None);
    }

    /// Takes every section out of the sidebar.
    pub fn remove_all(&self) {
        let imp = self.imp();
        let sections: Vec<SidebarSection> = imp.sections.iter().flatten().collect();
        imp.sections.remove_all();
        imp.items.models().remove_all();
        for section in &sections {
            section.joined(None);
        }
    }

    /// The section at `index`, if there is one.
    #[must_use]
    pub fn section(&self, index: u32) -> Option<SidebarSection> {
        self.imp().sections.item(index).and_downcast()
    }

    /// The item at `index` of every item, if there is one.
    #[must_use]
    pub fn item(&self, index: u32) -> Option<SidebarItem> {
        self.imp().items.item(index).and_downcast()
    }

    /// Calls `activated` with the index of each item activated.
    pub fn connect_activated<F>(&self, activated: F) -> glib::SignalHandlerId
    where
        F: Fn(&Self, u32) + 'static,
    {
        self.connect_closure(
            "activated",
            false,
            glib::closure_local!(move |sidebar: Self, index: u32| activated(&sidebar, index)),
        )
    }

    /// Calls `setup_menu` with the item whose context menu is about to
    /// open, and with none once it has closed.
    pub fn connect_setup_menu<F>(&self, setup_menu: F) -> glib::SignalHandlerId
    where
        F: Fn(&Self, Option<&SidebarItem>) + 'static,
    {
        self.connect_closure(
            "setup-menu",
            false,
            glib::closure_local!(move |sidebar: Self, item: Option<SidebarItem>| {
                setup_menu(&sidebar, item.as_ref());
            }),
        )
    }

    /// Connects what the sidebar follows, and shows it as a sidebar: once,
    /// as it is made.
    fn wired(&self) {
        let imp = self.imp();
        self.action_set_enabled("menu.popup", false);
        imp.items.selection().connect_selected_notify(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |_| sidebar.selection_changed()
        ));
        imp.items.connect_items_changed(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |items, _, removed, added| {
                // The first item added to an empty sidebar is selected.
                let count = items.n_items();
                if count > 0 && count + removed - added == 0 {
                    sidebar.set_selected(0);
                }
            }
        ));
        self.after_rows_changed(&imp.shown, Self::shown_changed);
        imp.sections.connect_items_changed(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |_, _, _, _| sidebar.sections_changed()
        ));
        imp.list.set_header_func(headed);
        imp.list.connect_row_selected(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |_, row| sidebar.row_selected(row)
        ));
        self.list_wired(&imp.list);
        self.rebuilt();
        self.placeholder_updated();
    }

    /// Calls `changed` once a list has made its rows for each change of
    /// `model`, the list's model: connected after the list, whose handler
    /// runs first.
    fn after_rows_changed(&self, model: &gtk::FilterListModel, changed: fn(&Self)) {
        model.connect_closure(
            "items-changed",
            true,
            glib::closure_local!(
                #[watch(rename_to = sidebar)]
                self,
                move |_: gtk::FilterListModel, _: u32, _: u32, _: u32| changed(sidebar)
            ),
        );
    }

    /// Wires `list`, the navigation list or a page's: its rows activated,
    /// and their context menu opened by a secondary click or a long press.
    fn list_wired(&self, list: &gtk::ListBox) {
        list.connect_row_activated(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |_, row| sidebar.item_activated(&item_of(row))
        ));
        let click = gtk::GestureClick::builder()
            .button(gdk::BUTTON_SECONDARY)
            .build();
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            #[weak]
            list,
            move |click, _, x, y| sidebar.menu_pointed(click.upcast_ref(), &list, x, y)
        ));
        list.add_controller(click);
        let press = gtk::GestureLongPress::builder()
            .touch_only(true)
            .delay_factor(2.0)
            .build();
        press.connect_pressed(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            #[weak]
            list,
            move |press, x, y| sidebar.menu_pointed(press.upcast_ref(), &list, x, y)
        ));
        list.add_controller(press);
    }

    /// How many items the sections before `section` hold together.
    fn items_before(&self, section: &SidebarSection) -> u32 {
        self.imp()
            .sections
            .iter::<SidebarSection>()
            .flatten()
            .take_while(|other| other != section)
            .map(|other| other.items().n_items())
            .sum()
    }

    /// Draws the navigation list's headers again: a section's title
    /// changed.
    fn headers_changed(&self) {
        self.imp().list.invalidate_headers();
    }

    /// A menu model changed: the action of the menu keys is there where the
    /// sidebar has one, as libadwaita has it, and each row says whether it
    /// has a menu.
    fn menus_changed(&self) {
        self.action_set_enabled("menu.popup", self.menu_model().is_some());
        self.popups_marked();
    }

    /// Shows the sections as the mode says: the rows of the other mode
    /// taken away first, so that an item's suffix is in one row at a time.
    fn rebuilt(&self) {
        let imp = self.imp();
        crate::menu::close(self);
        imp.list.bind_model(None::<&gio::ListModel>, Row::made);
        self.page_cleared();
        let mode = self.mode();
        match mode {
            SidebarMode::Sidebar => {
                imp.list.bind_model(Some(&imp.shown), Row::made);
                self.list_selection_updated();
                self.remove_css_class("page");
            }
            SidebarMode::Page => {
                self.page_built();
                self.add_css_class("page");
            }
        }
        imp.scrolled.set_visible(mode == SidebarMode::Sidebar);
        imp.page.set_visible(mode == SidebarMode::Page);
        self.popups_marked();
    }

    /// Fills the page: a group per section, its title over a boxed list of
    /// the items the filter keeps, hidden where it keeps none.
    fn page_built(&self) {
        let imp = self.imp();
        let groups: Vec<(adw::PreferencesGroup, gtk::ListBox)> = imp
            .sections
            .iter::<SidebarSection>()
            .flatten()
            .map(|section| self.group(&section))
            .collect();
        imp.groups.replace(groups);
    }

    /// The page's group of `section`, added to the page.
    fn group(&self, section: &SidebarSection) -> (adw::PreferencesGroup, gtk::ListBox) {
        let filtered = gtk::FilterListModel::new(Some(section.items()), self.filter());
        self.bind_property("filter", &filtered, "filter").build();
        let group = adw::PreferencesGroup::new();
        // A group's title is markup; a section's is text.
        section
            .bind_property("title", &group, "title")
            .transform_to(|_, title: Option<String>| {
                Some(glib::markup_escape_text(title.as_deref().unwrap_or_default()).to_string())
            })
            .sync_create()
            .build();
        filtered
            .bind_property("n-items", &group, "visible")
            .transform_to(|_, count: u32| Some(count > 0))
            .sync_create()
            .build();
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        list.bind_model(Some(&filtered), PageRow::made);
        self.after_rows_changed(&filtered, Self::popups_marked);
        self.list_wired(&list);
        group.add(&list);
        self.imp().page.add(&group);
        (group, list)
    }

    /// Empties the page, its rows first.
    fn page_cleared(&self) {
        let imp = self.imp();
        for (group, list) in imp.groups.take() {
            list.bind_model(None::<&gio::ListModel>, PageRow::made);
            imp.page.remove(&group);
        }
    }

    /// A section was added or taken out: the page has a group per section.
    fn sections_changed(&self) {
        if self.mode() == SidebarMode::Page {
            self.page_cleared();
            self.page_built();
            self.popups_marked();
        }
    }

    /// The rows shown, of the navigation list and of the page's lists.
    fn rows(&self) -> Vec<gtk::ListBoxRow> {
        let imp = self.imp();
        let lists: Vec<gtk::ListBox> = std::iter::once(imp.list.get())
            .chain(imp.groups.borrow().iter().map(|(_, list)| list.clone()))
            .collect();
        lists
            .iter()
            .flat_map(|list| (0..).map_while(|index| list.row_at_index(index)))
            .collect()
    }

    /// Says of every row whether its item has a context menu.
    fn popups_marked(&self) {
        for row in self.rows() {
            // An accessible property, which GTK keeps outside the
            // properties a binding reaches (R4.5).
            if self.menu_for(&item_of(&row)).is_some() {
                row.update_property(&[gtk::accessible::Property::HasPopup(true)]);
            } else {
                row.reset_property(gtk::AccessibleProperty::HasPopup);
            }
        }
    }

    /// The selection changed: said, and drawn.
    fn selection_changed(&self) {
        self.notify_selected();
        self.notify_selected_item();
        self.list_selection_updated();
    }

    /// Selects the selected item's row in the navigation list, or none
    /// where the item has none: none is selected, or the filter hides it.
    fn list_selection_updated(&self) {
        let row = self.selected_item().and_then(|item| self.row_of(&item));
        self.imp().list.select_row(row.as_ref());
    }

    /// The navigation list's row of `item`, if it has one.
    fn row_of(&self, item: &SidebarItem) -> Option<gtk::ListBoxRow> {
        let list = &self.imp().list;
        (0..)
            .map_while(|index| list.row_at_index(index))
            .find(|row| item_of(row) == *item)
    }

    /// The navigation list's rows changed: the placeholder, the selection
    /// and the rows' menus drawn again.
    fn shown_changed(&self) {
        self.placeholder_updated();
        self.list_selection_updated();
        self.popups_marked();
    }

    /// Shows the placeholder in the list's place where no item is left,
    /// and the list where any is.
    fn placeholder_updated(&self) {
        let imp = self.imp();
        let empty = imp.shown.n_items() == 0;
        let placeholder = imp.placeholder.borrow().clone();
        let covered = empty && placeholder.is_some();
        imp.scrolled.set_child_visible(!covered);
        imp.page.set_child_visible(!covered);
        if let Some(placeholder) = placeholder {
            placeholder.set_child_visible(empty);
        }
        if empty {
            self.add_css_class("empty");
        } else {
            self.remove_css_class("empty");
        }
    }

    /// The navigation list selected `row`, or none.
    fn row_selected(&self, row: Option<&gtk::ListBoxRow>) {
        if let Some(row) = row {
            self.set_selected(item_of(row).index());
        }
    }

    /// `item` was activated: selected, and said.
    fn item_activated(&self, item: &SidebarItem) {
        let index = item.index();
        self.set_selected(index);
        self.emit_by_name::<()>("activated", &[&index]);
    }

    /// The context menu of `item`: its section's, or the sidebar's.
    fn menu_for(&self, item: &SidebarItem) -> Option<gio::MenuModel> {
        item.section()
            .and_then(|section| section.menu_model())
            .or_else(|| self.menu_model())
    }

    /// A secondary click or a long press at `x`, `y` of `list`: the menu
    /// of the row there, if a row is there, taken from the list's other
    /// gestures.
    fn menu_pointed(&self, gesture: &gtk::Gesture, list: &gtk::ListBox, x: f64, y: f64) {
        if let Some(row) = list.row_at_y(whole(y)) {
            gesture.set_state(gtk::EventSequenceState::Claimed);
            let at = point(x, y);
            self.menu_opened(&row, list.compute_point(self, &at).unwrap_or(at));
        }
    }

    /// The Menu key or Shift+F10: the context menu of the selected item in
    /// a sidebar, of the focused row in a page -- where an item is
    /// selected, as libadwaita asks -- under the row's start.
    fn menu_by_key(&self) {
        if self.selected() == gtk::INVALID_LIST_POSITION {
            return;
        }
        let row = match self.mode() {
            SidebarMode::Sidebar => self.selected_item().and_then(|item| self.row_of(&item)),
            SidebarMode::Page => self.focused_row(),
        };
        if let Some(row) = row {
            let at = under_start(
                (row.width(), row.height()),
                self.direction() == gtk::TextDirection::Rtl,
            );
            self.menu_opened(&row, row.compute_point(self, &at).unwrap_or(at));
        }
    }

    /// The row that has the focus, or holds it, in the sidebar.
    fn focused_row(&self) -> Option<gtk::ListBoxRow> {
        self.root()
            .and_then(|root| root.focus())
            .filter(|focus| focus.is_ancestor(self))
            .and_then(|focus| focus.ancestor(gtk::ListBoxRow::static_type()))
            .and_downcast()
    }

    /// Opens the context menu of `row`'s item, where it has one, pointing
    /// at `point` of the sidebar, once `setup-menu` has said which item it
    /// is for: the kit's context menu, which the sidebar holds
    /// ([`crate::menu::context`]). While an item's menu is asked for, open,
    /// or not yet said closed, no other is: `setup-menu` names one item at a
    /// time.
    fn menu_opened(&self, row: &gtk::ListBoxRow, point: graphene::Point) {
        let item = item_of(row);
        let Some(model) = self.menu_for(&item) else {
            return;
        };
        let imp = self.imp();
        if imp.menu_item.borrow().is_some() {
            return;
        }
        imp.menu_item.replace(Some(item.clone()));
        self.emit_by_name::<()>("setup-menu", &[&Some(item)]);
        let menu = crate::menu::context(
            self,
            self,
            &model,
            Some((f64::from(point.x()), f64::from(point.y()))),
        );
        menu.connect_closed(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move |_| sidebar.menu_closed()
        ));
        row.add_css_class("has-open-popup");
        crate::menu::open(&menu);
    }

    /// The context menu closed: the rows drawn as before, and `setup-menu`
    /// told once what the menu did is done.
    fn menu_closed(&self) {
        for row in self.rows() {
            row.remove_css_class("has-open-popup");
        }
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = sidebar)]
            self,
            move || sidebar.menu_reset()
        ));
    }

    /// No item's menu is open any more.
    fn menu_reset(&self) {
        self.imp().menu_item.replace(None);
        self.emit_by_name::<()>("setup-menu", &[&None::<SidebarItem>]);
    }

    /// Gives the focus to the placeholder where it is shown, to the
    /// selected row or else the first in a sidebar, and to the first row
    /// of the first group shown in a page; whether one took it.
    fn focused(&self) -> bool {
        let imp = self.imp();
        let placeholder = imp.placeholder.borrow().clone();
        if let Some(placeholder) = placeholder.filter(gtk::Widget::is_child_visible) {
            return placeholder.grab_focus();
        }
        let row = match self.mode() {
            SidebarMode::Sidebar => self
                .selected_item()
                .and_then(|item| self.row_of(&item))
                .or_else(|| imp.list.row_at_index(0)),
            SidebarMode::Page => imp
                .groups
                .borrow()
                .iter()
                .filter(|(group, _)| group.is_visible())
                .find_map(|(_, list)| list.row_at_index(0)),
        };
        row.is_some_and(|row| row.grab_focus())
    }
}

/// The item a row of the sidebar's shows, in either mode: its `item`.
fn item_of(row: &gtk::ListBoxRow) -> SidebarItem {
    row.property("item")
}

/// Puts `value` in `cell`; whether it differed from what was there.
fn replaced<T: PartialEq>(cell: &RefCell<T>, value: T) -> bool {
    let differs = *cell.borrow() != value;
    if differs {
        cell.replace(value);
    }
    differs
}

/// Where an insertion at `position` of a list of `length` goes: there, or
/// at the end where `position` is negative or past it.
fn insertion(position: i32, length: u32) -> u32 {
    u32::try_from(position)
        .ok()
        .filter(|position| *position < length)
        .unwrap_or(length)
}

/// Whether a text is there and not empty: a label shown for it.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a binding's transform answers an Option"
)]
fn filled(_: &glib::Binding, text: Option<String>) -> Option<bool> {
    Some(text.is_some_and(|text| !text.is_empty()))
}

/// Puts `item`'s suffix in `bin` of `row`, and follows it until the row
/// leaves its list: a list keeps no row it has taken out, but whoever
/// still holds one must not keep the suffix from the row made after it --
/// a widget has one parent.
fn suffix_followed(item: &SidebarItem, bin: &adw::Bin, row: &gtk::ListBoxRow) {
    let child = item
        .bind_property("suffix", bin, "child")
        .sync_create()
        .build();
    item.bind_property("suffix", bin, "visible")
        .transform_to(|_, suffix: Option<gtk::Widget>| Some(suffix.is_some()))
        .sync_create()
        .build();
    row.connect_parent_notify(glib::clone!(
        #[weak]
        bin,
        move |row| {
            if row.parent().is_none() {
                child.unbind();
                bin.set_child(None::<&gtk::Widget>);
            }
        }
    ));
}

/// Binds what every row of `item` follows, in either mode: whether it is
/// shown; whether it can be used -- selected, activated, focused, even
/// where code asks, as GTK selects and activates an insensitive row --
/// and its tooltip.
fn shown_with(item: &SidebarItem, row: &gtk::ListBoxRow) {
    item.bind_property("visible", row, "visible")
        .sync_create()
        .build();
    for property in ["sensitive", "selectable", "activatable"] {
        item.bind_property("enabled", row, property)
            .sync_create()
            .build();
    }
    item.bind_property("tooltip", row, "tooltip-markup")
        .sync_create()
        .build();
}

/// What sets a row of the navigation list off from the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Header {
    /// Nothing: the row is of the section of the one before, or the first
    /// of an untitled first section.
    Nothing,
    /// The title of the row's section.
    Title(String),
    /// A separator: the row begins an untitled section after another.
    Separator,
}

impl Header {
    /// What sets off a row of a section with `title` -- none, or empty,
    /// where it has none -- the `first` row of the list or not, of the
    /// `same` section as the row before or not.
    fn of(title: Option<String>, first: bool, same: bool) -> Self {
        match title.filter(|title| !title.is_empty()) {
            _ if same => Self::Nothing,
            Some(title) => Self::Title(title),
            None if first => Self::Nothing,
            None => Self::Separator,
        }
    }

    /// The header drawn, as libadwaita 1.9's sidebar draws it: a `.header`
    /// holding a box with the `.heading` title, or a separator; `.first`
    /// on the list's first.
    fn drawn(self, first: bool) -> Option<gtk::Box> {
        let line: gtk::Widget = match self {
            Self::Nothing => return None,
            Self::Title(title) => {
                let label = gtk::Label::builder()
                    .label(title)
                    .xalign(0.0)
                    .hexpand(true)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .css_classes(["heading"])
                    .build();
                let line = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                line.append(&label);
                line.upcast()
            }
            Self::Separator => gtk::Separator::new(gtk::Orientation::Horizontal).upcast(),
        };
        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .css_classes(["header"])
            .build();
        if first {
            header.add_css_class("first");
        }
        header.append(&line);
        Some(header)
    }
}

/// Sets the header of `row`, which follows `before`.
fn headed(row: &gtk::ListBoxRow, before: Option<&gtk::ListBoxRow>) {
    let section = section_of(row);
    let title = section.as_ref().and_then(SidebarSection::title);
    let first = before.is_none();
    let same = section == before.and_then(section_of);
    row.set_header(Header::of(title, first, same).drawn(first).as_ref());
}

/// The section of the item `row` shows.
fn section_of(row: &gtk::ListBoxRow) -> Option<SidebarSection> {
    item_of(row).section()
}

/// Where a context menu the keyboard opened points: under the start of a
/// row of `size` -- its left edge, its right one where text runs from the
/// `right`.
fn under_start(size: (i32, i32), right: bool) -> graphene::Point {
    let (width, height) = size;
    let x = if right { width } else { 0 };
    point(f64::from(x), f64::from(height))
}

/// The whole pixel `coordinate` is in.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a widget's coordinates fit a pixel's"
)]
fn whole(coordinate: f64) -> i32 {
    coordinate.floor() as i32
}

/// The point at `x`, `y`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "graphene's points are single precision; a widget's coordinates fit"
)]
fn point(x: f64, y: f64) -> graphene::Point {
    graphene::Point::new(x as f32, y as f32)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{Header, insertion, replaced, under_start, whole};

    #[test]
    fn a_value_replaced_says_whether_it_changed() {
        let cell = RefCell::new(Some("one".to_owned()));
        assert!(!replaced(&cell, Some("one".to_owned())));
        assert!(replaced(&cell, None));
        assert_eq!(*cell.borrow(), None);
    }

    #[test]
    fn an_insertion_past_the_end_appends() {
        assert_eq!(insertion(0, 0), 0);
        assert_eq!(insertion(1, 3), 1);
        assert_eq!(insertion(3, 3), 3);
        assert_eq!(insertion(7, 3), 3);
        assert_eq!(insertion(-1, 3), 3);
        assert_eq!(insertion(i32::MIN, 3), 3);
    }

    #[test]
    fn a_header_sets_off_a_new_section_alone() {
        let titled = || Some("Places".to_owned());
        let title = Header::Title("Places".to_owned());
        assert_eq!(Header::of(titled(), true, false), title);
        assert_eq!(Header::of(titled(), false, false), title);
        assert_eq!(Header::of(None, true, false), Header::Nothing);
        assert_eq!(Header::of(None, false, false), Header::Separator);
        assert_eq!(
            Header::of(Some(String::new()), false, false),
            Header::Separator
        );
        assert_eq!(Header::of(titled(), false, true), Header::Nothing);
        assert_eq!(Header::of(None, false, true), Header::Nothing);
    }

    #[test]
    fn a_menu_opened_by_the_keyboard_points_under_the_row_s_start() {
        let at = |right| {
            let point = under_start((200, 40), right);
            (point.x(), point.y())
        };
        assert_eq!(at(false), (0.0, 40.0));
        assert_eq!(at(true), (200.0, 40.0));
    }

    #[test]
    fn a_coordinate_is_in_the_pixel_it_falls_in() {
        assert_eq!(whole(0.0), 0);
        assert_eq!(whole(7.9), 7);
        assert_eq!(whole(-0.5), -1);
    }
}
