// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/quickSettings.js`, `js/ui/status/system.js`,
//! `js/ui/status/volume.js`, `js/ui/status/brightness.js`, `js/ui/status/doNotDisturb.js`;
//! ported to Rust and GTK 4, a submenu a revealer under its row, keep awake added.
//!
//! The quick settings menu the top bar's system area opens: gnome-shell's
//! `QuickSettingsMenu` (`js/ui/quickSettings.js`) -- the
//! grid of two columns, the system row with its power menu
//! (`js/ui/status/system.js`), the volume's sliders (`status/volume.js`),
//! the brightness slider (`status/brightness.js`), Do Not Disturb
//! (`status/doNotDisturb.js`) and keep awake (roadmap M12.41), new in the
//! port, GNOME's Caffeine extension as a quick toggle.
//!
//! - **The grid** holds the items [`atomos_shell_model::quick_settings::rows`]
//!   lays out of those shown, in the menu's order: an item is added by a
//!   variant of [`Item`], which [`shown`] and the template's widget for it
//!   take, never by a second menu. An item whose service no image lays is
//!   not shown (the rulebook, R21.9) -- Do Not Disturb, until its daemon
//!   is laid --, and a toggle alone in its row keeps its column beside an
//!   empty half, as upstream's grid.
//! - **A submenu** is one mechanism for every item that
//!   [`Item::has_submenu`]: the button that opens it -- a
//!   [`crate::quick_menu_toggle::QuickMenuToggle`]'s, a slider's arrow --
//!   shows it open, it expands in place under its row, pushing the rows
//!   below down, as upstream's
//!   overlay does -- a `GtkRevealer`, sliding by its own motion (decision
//!   0257, disclosure) --, one is open at a time
//!   ([`atomos_shell_model::quick_settings::submenu`]), the rest of the
//!   grid is dimmed while it is open, and Escape closes it before the
//!   menu. An item's submenu is named in one place,
//!   [`QuickSettingsMenu::submenu_of`]: the system row's power menu, and
//!   each volume slider's menu of devices.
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
//! - **The volume's sliders** (`OutputStreamSlider`, `InputStreamSlider`)
//!   are built as the brightness slider is: each writes the percent it
//!   reaches, by a drag or by a key's step of its own -- the settings
//!   daemon has no step of the sound --, its icon mutes and unmutes it
//!   (`.output-mute`, `.input-mute`), and its arrow, shown where there is
//!   more than one device, opens its menu of devices, the chosen one
//!   checked; an item chosen asks for its device (`.output-device`,
//!   `.input-device`, the device's name) and closes the menu. The grid is
//!   laid out again as a slider comes or goes. Upstream's "Sound Settings"
//!   item under the devices, which asks the Settings' `app.show-panel` for
//!   `sound`, comes with the quick settings' port onto the library
//!   (roadmap M22.576), as the battery's button's Power page does (the
//!   rulebook, R21.9), and its sound as the volume changes waits for a
//!   sound player in the shell.

mod imp;

use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_POWER_MENU_ENTRIES;
use atomos_shell_model::quick_settings::{self, Device, Direction, Item, Span};
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::messages;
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

/// The output's icon's action: mutes it, or unmutes it where it is muted.
pub const OUTPUT_MUTE: &str = "quick-settings.output-mute";

/// The input's icon's action, as the output's.
pub const INPUT_MUTE: &str = "quick-settings.input-mute";

/// The action of an output's item in the output's menu of devices: the
/// device of the name it is given becomes the default output.
pub const OUTPUT_DEVICE: &str = "quick-settings.output-device";

/// The action of an input's item, as the output's.
pub const INPUT_DEVICE: &str = "quick-settings.input-device";

/// The icon that marks the chosen device (`PopupMenu.Ornament.CHECK`),
/// Adwaita's check mark.
const CHECK: &str = "object-select-symbolic";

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

    /// The slider of `direction`'s volume.
    #[must_use]
    pub fn volume_scale(&self, direction: Direction) -> gtk::Scale {
        let imp = self.imp();
        match direction {
            Direction::Output => imp.output_scale.get(),
            Direction::Input => imp.input_scale.get(),
        }
    }

    /// The icon of `direction`'s slider, the button that mutes it.
    #[must_use]
    pub fn mute_button(&self, direction: Direction) -> gtk::Button {
        let imp = self.imp();
        match direction {
            Direction::Output => imp.output_mute.get(),
            Direction::Input => imp.input_mute.get(),
        }
    }

    /// The submenu of `item` and the button that opens it, the template's:
    /// the one place an item's submenu is named; none for an item without
    /// one. The power menu opens by the system row's
    /// [`crate::quick_menu_toggle::QuickMenuToggle`], a menu of devices by
    /// its slider's arrow.
    #[must_use]
    pub fn submenu_of(&self, item: Item) -> Option<(gtk::ToggleButton, gtk::Revealer)> {
        let imp = self.imp();
        match item {
            Item::System => Some((imp.power.opener(), imp.power_menu.get())),
            Item::Output => Some((imp.output_arrow.get(), imp.output_menu.get())),
            Item::Input => Some((imp.input_arrow.get(), imp.input_menu.get())),
            Item::Brightness | Item::DoNotDisturb | Item::KeepAwake => None,
        }
    }

    /// The item whose submenu is open, where one is.
    #[must_use]
    pub fn open_submenu(&self) -> Option<Item> {
        self.imp().open.get()
    }

    /// Opens `item`'s submenu where `opened`, closing another, or closes
    /// it: the button that opens it shows so, and says it to a screen
    /// reader; its menu slides in or out, and the rest of the grid is
    /// dimmed while one is open. Opened, the focus goes to its first
    /// action; closed, back to its button where it was in the menu.
    pub fn set_submenu(&self, item: Item, opened: bool) {
        let imp = self.imp();
        let before = imp.open.get();
        let after = quick_settings::submenu(before, item, opened);
        if after == before {
            return;
        }
        imp.open.set(after);
        for each in Item::ALL {
            if let Some((opener, menu)) = self.submenu_of(each) {
                let shown = after == Some(each);
                menu.set_reveal_child(shown);
                opener.set_active(shown);
                opener.update_state(&[gtk::accessible::State::Expanded(Some(shown))]);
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
            if let Some((opener, _)) = closed {
                opener.grab_focus();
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
            Item::Output => imp.output.get().upcast(),
            Item::Input => imp.input.get().upcast(),
            Item::Brightness => imp.brightness.get().upcast(),
            Item::DoNotDisturb => imp.do_not_disturb_toggle.get().upcast(),
            Item::KeepAwake => imp.keep_awake_toggle.get().upcast(),
        }
    }

    /// Lays the items shown into the grid's rows again, each submenu under
    /// its row; the submenu of an item no longer shown closed.
    fn laid_out(&self) {
        let imp = self.imp();
        let model = self.quick_settings();
        if let Some(open) = self.open_submenu().filter(|open| !shown(*open, &model)) {
            self.set_submenu(open, false);
        }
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
                    // A toggle alone in its row takes its column, as in
                    // upstream's grid, and an empty half the other.
                    let taken: u8 = row.iter().map(|item| item.span().columns()).sum();
                    for _ in taken..quick_settings::COLUMNS {
                        line.append(&gtk::Box::new(gtk::Orientation::Horizontal, 0));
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

    /// Follows the sound of `direction`: its slider writes what it reaches,
    /// its icon is named for what pressing it does (`iconLabel`), its menu
    /// of devices is made again as the daemon's list or its choice changes,
    /// and closes as there is no longer more than one device to choose.
    fn follow_sound(&self, direction: Direction) {
        let model = self.quick_settings();
        let word = direction.word().to_lowercase();
        model
            .bind_property(
                &format!("{word}-volume"),
                &self.volume_scale(direction).adjustment(),
                "value",
            )
            .transform_to(|_, volume: i32| Some(f64::from(volume.max(0))))
            .sync_create()
            .build();
        self.volume_scale(direction)
            .connect_change_value(glib::clone!(
                #[weak]
                model,
                #[upgrade_or]
                glib::Propagation::Stop,
                move |_, _, value| slid_volume(&model, direction, value)
            ));
        let named = glib::clone!(
            #[weak(rename_to = menu)]
            self,
            move |model: &QuickSettings| {
                let muted = match direction {
                    Direction::Output => model.output_muted(),
                    Direction::Input => model.input_muted(),
                };
                let label = messages::text(if muted {
                    &messages::UNMUTE
                } else {
                    &messages::MUTE
                });
                menu.mute_button(direction)
                    .update_property(&[gtk::accessible::Property::Label(&label)]);
            }
        );
        named(&model);
        model.connect_notify_local(Some(&format!("{word}-muted")), move |model, _| {
            named(model);
        });
        let listed = glib::clone!(
            #[weak(rename_to = menu)]
            self,
            move || menu.listed(direction)
        );
        listed();
        let again = listed.clone();
        model
            .devices(direction)
            .connect_items_changed(move |_, _, _, _| again());
        let chosen = match direction {
            Direction::Output => "output-device",
            Direction::Input => "input-device",
        };
        model.connect_notify_local(Some(chosen), move |_, _| listed());
        model.connect_notify_local(
            Some(&format!("{word}-menu-enabled")),
            glib::clone!(
                #[weak(rename_to = menu)]
                self,
                move |model, _| {
                    let enabled = match direction {
                        Direction::Output => model.output_menu_enabled(),
                        Direction::Input => model.input_menu_enabled(),
                    };
                    if !enabled {
                        menu.set_submenu(direction.item(), false);
                    }
                }
            ),
        );
    }

    /// The menu of `direction`'s devices made again: an item for each
    /// device the daemon lists, in its order, the chosen one checked. Where
    /// an item had the focus -- a person in the menu as a device comes or
    /// goes --, the item of the same device takes it again, or the first
    /// where that device is gone.
    fn listed(&self, direction: Direction) {
        let imp = self.imp();
        let model = self.quick_settings();
        let (list, chosen, action) = match direction {
            Direction::Output => (
                imp.output_devices.get(),
                model.output_device(),
                OUTPUT_DEVICE,
            ),
            Direction::Input => (imp.input_devices.get(), model.input_device(), INPUT_DEVICE),
        };
        let focused = list.focus_child().map(|item| device_of(&item));
        while let Some(item) = list.first_child() {
            list.remove(&item);
        }
        // The list holds devices alone; an object of another type would be
        // no device to show.
        let items: Vec<gtk::Button> = model
            .devices(direction)
            .iter::<glib::BoxedAnyObject>()
            .filter_map(Result::ok)
            .filter_map(|object| {
                let device = object.try_borrow::<Device>().ok()?;
                Some(device_item(&device, action, device.name == chosen))
            })
            .collect();
        for item in &items {
            list.append(item);
        }
        if let Some(focused) = focused {
            // A menu that had the focus has an item to take it.
            std::iter::successors(list.first_child(), gtk::Widget::next_sibling)
                .find(|item| focused.is_some() && device_of(item) == focused)
                .or_else(|| list.first_child())
                .iter()
                .for_each(|item| {
                    item.grab_focus();
                });
        }
    }

    /// What the power menu's entries show, each as a person sees it, in
    /// the menu's order: its name, then `hidden`, `offered`, or `greyed`
    /// with the reason shown under its name -- `Suspend greyed (Not
    /// allowed on this computer), Restart\u{2026} offered, ...` --, read of
    /// the widgets, not of the model they are made from (roadmap M22.377).
    #[must_use]
    pub fn power_entries(&self) -> String {
        let imp = self.imp();
        [
            (&*imp.suspend, Some(&*imp.suspend_hindrance)),
            (&*imp.restart, Some(&*imp.restart_hindrance)),
            (&*imp.power_off, Some(&*imp.power_off_hindrance)),
            (&*imp.log_out, None),
        ]
        .into_iter()
        .map(|(entry, hindrance)| entry_shown(entry, hindrance))
        .collect::<Vec<_>>()
        .join(", ")
    }

    /// The power menu's entries said to the journal once what changed
    /// them settled, where they show what they did not when said last: the
    /// one record of what a person was offered, which the desktop's QEMU
    /// test reads.
    fn power_entries_changed(&self) {
        let imp = self.imp();
        if imp.entries_due.replace(true) {
            return;
        }
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = menu)]
            self,
            move || {
                let imp = menu.imp();
                imp.entries_due.set(false);
                let said = menu.power_entries();
                if imp.entries_said.borrow().as_deref() != Some(said.as_str()) {
                    atomos_journal::say(
                        Priority::Info,
                        &SHELL_POWER_MENU_ENTRIES,
                        format_args!("the power menu's entries: {said}"),
                    );
                    imp.entries_said.replace(Some(said));
                }
            }
        ));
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
        // The launch counted from the click, not from the future's first
        // poll ([`State::closings`]).
        let started = self
            .state()
            .start(&bus, &info, context.upcast_ref(), token.as_deref());
        glib::spawn_future_local(async move {
            if let Err(error) = started.await {
                crate::journal::app_not_started(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the Settings could not be started: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
            }
        });
    }
}

/// Whether `item` is shown, by what `model` knows: the one decision each
/// item makes, so that a new item is laid out by adding its arm. The system
/// row always is -- its parts show themselves -- the brightness where the
/// panel has a backlight, and Do Not Disturb and keep awake wherever an
/// image lays the service each acts through (`Item::laid`; the rulebook,
/// R21.9): upstream shows Do Not Disturb always, as its shell is the
/// notification daemon, and a toggle whose daemon no image lays would do
/// nothing.
#[must_use]
pub fn shown(item: Item, model: &QuickSettings) -> bool {
    match item {
        Item::System => true,
        Item::DoNotDisturb | Item::KeepAwake => item.laid(),
        Item::Output => model.output_shown(),
        Item::Input => model.input_shown(),
        Item::Brightness => model.backlight(),
    }
}

/// What a move of a volume's slider of `direction` asks: the percent it
/// reached, whatever moved it -- a drag, a click, a key's step of the
/// scale's own, ten percent as upstream's slider steps --, which the
/// slider shows at once. The settings daemon has no step of the sound to
/// ask instead.
#[must_use]
pub fn slid_volume(model: &QuickSettings, direction: Direction, value: f64) -> glib::Propagation {
    model.ask_volume(direction, quick_settings::written(value));
    glib::Propagation::Proceed
}

/// The name of the device `item` chooses, where it is a device's item.
fn device_of(item: &gtk::Widget) -> Option<String> {
    item.downcast_ref::<gtk::Button>()
        .and_then(gtk::prelude::ActionableExt::action_target_value)
        .and_then(|target| target.get::<String>())
}

/// The item of `device` in a menu of devices: its description, and a check
/// mark where it is the `chosen` one (`PopupMenu.Ornament.CHECK`), told a
/// screen reader as a radio item's checked state; pressed, it runs
/// `action` with the device's name.
fn device_item(device: &Device, action: &str, chosen: bool) -> gtk::Button {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    content.append(
        &gtk::Label::builder()
            .label(&device.description)
            .xalign(0.0)
            .hexpand(true)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build(),
    );
    content.append(
        &gtk::Image::builder()
            .icon_name(CHECK)
            .accessible_role(gtk::AccessibleRole::Presentation)
            .visible(chosen)
            .build(),
    );
    let item = gtk::Button::builder()
        .child(&content)
        .accessible_role(gtk::AccessibleRole::MenuItemRadio)
        .action_name(action)
        .action_target(&device.name.to_variant())
        .css_classes(["popup-menu-item"])
        .build();
    let checked = if chosen {
        gtk::AccessibleTristate::True
    } else {
        gtk::AccessibleTristate::False
    };
    item.update_state(&[gtk::accessible::State::Checked(checked)]);
    item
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

/// What `entry` of the power menu shows: its name -- its label's, or its
/// first line's --, then `hidden`, `offered`, or `greyed` with the text of
/// `hindrance` where that is shown.
fn entry_shown(entry: &gtk::Button, hindrance: Option<&gtk::Label>) -> String {
    let child = entry.child();
    let name = child
        .clone()
        .and_downcast::<gtk::Label>()
        .or_else(|| child.and_then(|child| child.first_child()).and_downcast())
        .map_or_default(|label| label.label().to_string());
    let why = hindrance
        .filter(|label| label.is_visible())
        .map(gtk::Label::label);
    match (entry.is_visible(), entry.is_sensitive(), why) {
        (false, _, _) => format!("{name} hidden"),
        (true, true, _) => format!("{name} offered"),
        (true, false, why) => format!(
            "{name} greyed{}",
            why.map_or_default(|why| format!(" ({why})"))
        ),
    }
}

/// The first action `menu` offers, to take the focus as it opens.
fn first_offered(menu: &gtk::Revealer) -> Option<gtk::Widget> {
    first_button(&menu.child()?)
}

/// The first button shown under `widget` that can be chosen, depth first:
/// a submenu's items stand in its box, or in a box of their own there; an
/// entry shown greyed takes no focus (roadmap M22.377).
fn first_button(widget: &gtk::Widget) -> Option<gtk::Widget> {
    let mut child = widget.first_child();
    while let Some(widget) = child {
        if widget.is_visible() {
            if widget.is::<gtk::Button>() {
                if widget.is_sensitive() {
                    return Some(widget);
                }
            } else if let Some(found) = first_button(&widget) {
                return Some(found);
            }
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
