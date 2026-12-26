// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings menu the top bar's system area opens: gnome-shell's
//! `QuickSettingsMenu` (`js/ui/quickSettings.js`, main at 119761e) -- the
//! grid of two columns, the system row with its power menu
//! (`js/ui/status/system.js`), the brightness slider
//! (`status/brightness.js`), Do Not Disturb (`status/doNotDisturb.js`)
//! and keep awake (roadmap M12.41), new in the port, GNOME's Caffeine
//! extension as a quick toggle.
//!
//! - **The grid** holds the items [`atomos_shell_model::quick_settings::rows`]
//!   lays out of those shown, in the menu's order: an item is added by a
//!   variant of [`Item`], which [`shown`] and the template's widget for it
//!   take, never by a second menu.
//! - **A submenu** is one mechanism for every item that
//!   [`Item::has_submenu`]: its [`QuickMenuToggle`] opens it, it expands in
//!   place under its row, pushing the rows below down, as upstream's
//!   overlay does -- a `GtkRevealer`, sliding by its own motion (decision
//!   0257, disclosure) --, one is open at a time
//!   ([`atomos_shell_model::quick_settings::submenu`]), the rest of the
//!   grid is dimmed while it is open, and Escape closes it before the
//!   menu. An item's submenu is named in one place, [`QuickSettingsMenu::submenu_of`];
//!   the system row's power menu is the first.
//! - **Its commands are actions** (R4.4): `quick-settings.do-not-disturb`
//!   and `quick-settings.keep-awake` are the menu's properties as stateful
//!   actions; `quick-settings.settings`,
//!   `.suspend`, `.restart`, `.power-off` and `.log-out` act and close the
//!   menu, as upstream's `Main.panel.closeQuickSettings()`. Lock is not
//!   here until the compositor locks on logind's `Lock` (roadmap M22.109):
//!   no control that looks as if it locks and does not.
//! - **The brightness slider** writes the percent the person drags it to,
//!   and steps by the settings daemon's own steps for a key, as the
//!   brightness keys do; it shows what the daemon says, and what the person
//!   drags it to while the writes run. The grid is laid out again only as
//!   the backlight comes or goes, never as the slider moves: the slider
//!   keeps its drag and its focus.

mod imp;

use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_APP_NOT_STARTED;
use atomos_shell_model::quick_settings::{self, Item, Span};
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::quick_menu_toggle::QuickMenuToggle;
use crate::quick_settings::QuickSettings;
use crate::state::State;

/// Do Not Disturb's action, the menu's `do-not-disturb` property.
pub const DO_NOT_DISTURB: &str = "quick-settings.do-not-disturb";

/// Keep awake's action, the menu's `keep-awake` property.
pub const KEEP_AWAKE: &str = "quick-settings.keep-awake";

/// Settings' action, the battery's as well.
pub const SETTINGS: &str = "quick-settings.settings";

/// Suspend's action.
pub const SUSPEND: &str = "quick-settings.suspend";

/// Restart's action.
pub const RESTART: &str = "quick-settings.restart";

/// Power Off's action.
pub const POWER_OFF: &str = "quick-settings.power-off";

/// Log Out's action.
pub const LOG_OUT: &str = "quick-settings.log-out";

/// The space between the grid's rows and columns: `spacing-rows` and
/// `spacing-columns`, `$base_padding * 2` (`_quick-settings.scss:10-13`).
const SPACING: i32 = 12;

glib::wrapper! {
    /// The quick settings menu.
    pub struct QuickSettingsMenu(ObjectSubclass<imp::QuickSettingsMenu>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl QuickSettingsMenu {
    /// The menu of `quick_settings`, starting apps through `state`.
    #[must_use]
    pub fn new(quick_settings: &QuickSettings, state: &State) -> Self {
        glib::Object::builder()
            .property("quick-settings", quick_settings)
            .property("state", state)
            .build()
    }

    /// The brightness slider.
    #[must_use]
    pub fn brightness_scale(&self) -> gtk::Scale {
        self.imp().brightness_scale.get()
    }

    /// The submenu of `item` and the toggle that opens it, the template's:
    /// the one place an item's submenu is named; none for an item without
    /// one.
    #[must_use]
    pub fn submenu_of(&self, item: Item) -> Option<(QuickMenuToggle, gtk::Revealer)> {
        let imp = self.imp();
        match item {
            Item::System => Some((imp.power.get(), imp.power_menu.get())),
            Item::Brightness | Item::DoNotDisturb | Item::KeepAwake => None,
        }
    }

    /// The item whose submenu is open, where one is.
    #[must_use]
    pub fn open_submenu(&self) -> Option<Item> {
        self.imp().open.get()
    }

    /// Opens `item`'s submenu where `opened`, closing another, or closes
    /// it: its toggle shows so, its menu slides in or out, and the rest of
    /// the grid is dimmed while one is open. Opened, the focus goes to its
    /// first action; closed, back to its toggle where it was in the menu.
    pub fn set_submenu(&self, item: Item, opened: bool) {
        let imp = self.imp();
        let before = imp.open.get();
        let after = quick_settings::submenu(before, item, opened);
        if after == before {
            return;
        }
        imp.open.set(after);
        for each in Item::ALL {
            if let Some((toggle, menu)) = self.submenu_of(each) {
                let shown = after == Some(each);
                menu.set_reveal_child(shown);
                toggle.set_menu_open(shown);
            }
        }
        if after.is_some() {
            imp.grid.add_css_class("submenu-open");
        } else {
            imp.grid.remove_css_class("submenu-open");
        }
        if let Some((_, menu)) = after.and_then(|open| self.submenu_of(open)) {
            if let Some(first) = first_offered(&menu) {
                first.grab_focus();
            }
        } else {
            let closed = before
                .and_then(|closed| self.submenu_of(closed))
                .filter(|_| self.focus_child().is_some());
            if let Some((toggle, _)) = closed {
                toggle.opener().grab_focus();
            }
        }
    }

    /// Closes the submenu open, where one is.
    pub fn close_submenu(&self) {
        if let Some(open) = self.open_submenu() {
            self.set_submenu(open, false);
        }
    }

    /// The items of the grid, in the rows they are laid in: each row's
    /// items, read back from the widgets.
    #[must_use]
    pub fn laid(&self) -> Vec<Vec<Item>> {
        let item_of = |widget: &gtk::Widget| {
            Item::ALL
                .into_iter()
                .find(|item| self.widget_of(*item) == *widget)
        };
        let mut rows = Vec::new();
        let mut child = self.imp().grid.first_child();
        while let Some(widget) = child {
            match item_of(&widget) {
                Some(item) => rows.push(vec![item]),
                None if widget.has_css_class("quick-settings-row") => {
                    let mut row = Vec::new();
                    let mut inner = widget.first_child();
                    while let Some(held) = inner {
                        row.extend(item_of(&held));
                        inner = held.next_sibling();
                    }
                    rows.push(row);
                }
                None => {}
            }
            child = widget.next_sibling();
        }
        rows
    }

    /// The widget of `item`, the template's: the one place an item's
    /// widget is named.
    fn widget_of(&self, item: Item) -> gtk::Widget {
        let imp = self.imp();
        match item {
            Item::System => imp.system.get().upcast(),
            Item::Brightness => imp.brightness.get().upcast(),
            Item::DoNotDisturb => imp.do_not_disturb_toggle.get().upcast(),
            Item::KeepAwake => imp.keep_awake_toggle.get().upcast(),
        }
    }

    /// Lays the items shown into the grid's rows again, each submenu under
    /// its row.
    fn laid_out(&self) {
        let imp = self.imp();
        let model = self.quick_settings();
        for item in Item::ALL {
            detached(&self.widget_of(item));
            if let Some((_, menu)) = self.submenu_of(item) {
                detached(menu.upcast_ref());
            }
        }
        while let Some(row) = imp.grid.first_child() {
            imp.grid.remove(&row);
        }
        let held: Vec<Item> = Item::ALL
            .into_iter()
            .filter(|item| shown(*item, &model))
            .collect();
        for (index, row) in quick_settings::rows(&held).into_iter().enumerate() {
            let line: gtk::Widget = match row.as_slice() {
                [item] if item.span() == Span::Whole => self.widget_of(*item),
                _ => {
                    let line = gtk::Box::builder()
                        .spacing(SPACING)
                        .homogeneous(true)
                        .css_classes(["quick-settings-row"])
                        .build();
                    for item in &row {
                        line.append(&self.widget_of(*item));
                    }
                    line.upcast()
                }
            };
            line.set_margin_top(if index == 0 { 0 } else { SPACING });
            imp.grid.append(&line);
            for (_, menu) in row.iter().filter_map(|item| self.submenu_of(*item)) {
                imp.grid.append(&menu);
            }
        }
    }

    /// Escape closes an open submenu before the menu.
    fn key_pressed(&self, key: gtk::gdk::Key) -> glib::Propagation {
        match self.open_submenu() {
            Some(open) if key == gtk::gdk::Key::Escape => {
                self.set_submenu(open, false);
                glib::Propagation::Stop
            }
            _ => glib::Propagation::Proceed,
        }
    }

    /// An action was taken: the menu closes, as upstream's
    /// `closeQuickSettings`.
    fn done(&self) {
        self.close_submenu();
        if let Some(popover) = self
            .ancestor(gtk::Popover::static_type())
            .and_downcast::<gtk::Popover>()
        {
            popover.popdown();
        }
    }

    /// Starts the Settings by D-Bus activation, as the dock starts an app,
    /// handed the activation token; a failure is said to the journal.
    fn open_settings(&self) {
        let model = self.quick_settings();
        let (Some(info), Some(bus)) = (model.settings(), model.session()) else {
            return;
        };
        let context = self.display().app_launch_context();
        let token = context.startup_notify_id(Some(&info), &[]);
        let state = self.state();
        glib::spawn_future_local(async move {
            if let Err(error) = state
                .start(&bus, &info, context.upcast_ref(), token.as_deref())
                .await
            {
                atomos_journal::say(
                    Priority::Warning,
                    &SHELL_APP_NOT_STARTED,
                    format_args!(
                        "the Settings could not be started: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
        });
    }
}

/// Whether `item` is shown, by what `model` knows: the one decision each
/// item makes, so that a new item is laid out by adding its arm. The system
/// row always is -- its parts show themselves -- the brightness where the
/// panel has a backlight, Do Not Disturb always, as upstream's, and keep
/// awake always: the person's own, which needs no owner to be there.
#[must_use]
pub fn shown(item: Item, model: &QuickSettings) -> bool {
    match item {
        Item::System | Item::DoNotDisturb | Item::KeepAwake => true,
        Item::Brightness => model.backlight(),
    }
}

/// What a move of the brightness slider asks: a key's step -- an arrow, a
/// page -- the daemon's own step up or down, the slider moved only by the
/// daemon's answer; a drag, a click or a wheel the percent it reached,
/// which the slider shows at once.
#[must_use]
pub fn slid(model: &QuickSettings, scroll: gtk::ScrollType, value: f64) -> glib::Propagation {
    use gtk::ScrollType as Scroll;
    match scroll {
        Scroll::StepBackward
        | Scroll::StepDown
        | Scroll::StepLeft
        | Scroll::PageBackward
        | Scroll::PageDown
        | Scroll::PageLeft => {
            model.step_brightness(false);
            glib::Propagation::Stop
        }
        Scroll::StepForward
        | Scroll::StepUp
        | Scroll::StepRight
        | Scroll::PageForward
        | Scroll::PageUp
        | Scroll::PageRight => {
            model.step_brightness(true);
            glib::Propagation::Stop
        }
        _ => {
            model.ask_brightness(quick_settings::written(value));
            glib::Propagation::Proceed
        }
    }
}

/// The symbolic form of an app's `icon`, as gnome-shell draws the
/// Settings' icon in the system row (`-st-icon-style: symbolic`): a themed
/// icon's names, each with `-symbolic` first; any other icon as it is.
#[must_use]
pub fn symbolic(icon: &gio::Icon) -> gio::Icon {
    match icon.downcast_ref::<gio::ThemedIcon>() {
        Some(themed) => {
            let names: Vec<String> = themed
                .names()
                .iter()
                .flat_map(|name| [format!("{name}-symbolic"), name.to_string()])
                .collect();
            gio::ThemedIcon::from_names(&names.iter().map(String::as_str).collect::<Vec<_>>())
                .upcast()
        }
        None => icon.clone(),
    }
}

/// The first action `menu` offers, to take the focus as it opens.
fn first_offered(menu: &gtk::Revealer) -> Option<gtk::Widget> {
    let mut child = menu.child()?.first_child();
    while let Some(widget) = child {
        if widget.is::<gtk::Button>() && widget.is_visible() {
            return Some(widget);
        }
        child = widget.next_sibling();
    }
    None
}

/// `widget` taken out of the box that holds it, where one does.
fn detached(widget: &gtk::Widget) {
    if let Some(parent) = widget.parent().and_downcast::<gtk::Box>() {
        parent.remove(widget);
    }
}
