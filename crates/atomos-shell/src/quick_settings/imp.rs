// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings' `ViewModel`'s subclass.

use std::cell::{Cell, RefCell};

use atomos_desktop_kit::inhibit::Inhibitor;
use atomos_shell_model::quick_settings::{Holders, PowerMenu, Slider, Sound, Toggle};
use glib::prelude::*;
use glib::subclass::prelude::*;

/// The quick settings' `ViewModel`'s subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::QuickSettings)]
pub struct QuickSettings {
    /// The panel's brightness in percent; -1 where there is no backlight.
    #[property(get)]
    pub(super) brightness: Cell<i32>,
    /// Whether the panel has a backlight: the brightness slider is shown.
    #[property(get)]
    pub(super) backlight: Cell<bool>,
    /// The batteries' charge in percent; -1 where there is no battery.
    #[property(get)]
    pub(super) battery: Cell<i32>,
    /// Whether a battery is being charged.
    #[property(get)]
    pub(super) charging: Cell<bool>,
    /// Whether there is a battery to show.
    #[property(get)]
    pub(super) battery_shown: Cell<bool>,
    /// The system area's icon of the menu: the battery's, or the power
    /// icon.
    #[property(get)]
    pub(super) power_icon: RefCell<String>,
    /// The battery's charge as the person reads it.
    #[property(get)]
    pub(super) percentage: RefCell<String>,
    /// Whether the system area shows the charge beside the battery
    /// (`org.gnome.desktop.interface show-battery-percentage`).
    #[property(get, set = Self::set_show_percentage)]
    pub(super) show_percentage: Cell<bool>,
    /// Whether the system area shows the charge now: asked, and a battery.
    #[property(get)]
    pub(super) percentage_shown: Cell<bool>,
    /// Do Not Disturb, as shown; set, the notification daemon is asked.
    #[property(get, set = Self::set_do_not_disturb)]
    pub(super) do_not_disturb: Cell<bool>,
    /// Whether the notification daemon has said its state.
    #[property(get)]
    pub(super) notifications_reached: Cell<bool>,
    /// Keeping awake (roadmap M12.41): the session's inhibition of the
    /// screen's blanking and the machine's sleep, held while it is on, and
    /// so whether it is on -- there is no second record of it; asked by
    /// [`super::QuickSettings::ask_keep_awake`].
    #[property(name = "keep-awake", get = Self::kept_awake, type = bool)]
    pub(super) awake: RefCell<Option<Inhibitor>>,
    /// The application the inhibition is held in: the top bar's.
    pub(super) application: glib::WeakRef<gtk::Application>,
    /// Whether the power menu offers Suspend.
    #[property(get)]
    pub(super) can_suspend: Cell<bool>,
    /// Whether the power menu offers Restart.
    #[property(get)]
    pub(super) can_restart: Cell<bool>,
    /// Whether the power menu offers Power Off.
    #[property(get)]
    pub(super) can_power_off: Cell<bool>,
    /// Whether the power menu offers Log Out.
    #[property(get)]
    pub(super) can_log_out: Cell<bool>,
    /// Whether the power menu shows Suspend: offered, or shown greyed with
    /// its reason.
    #[property(get)]
    pub(super) suspend_shown: Cell<bool>,
    /// Whether the power menu shows Restart, likewise.
    #[property(get)]
    pub(super) restart_shown: Cell<bool>,
    /// Whether the power menu shows Power Off, likewise.
    #[property(get)]
    pub(super) power_off_shown: Cell<bool>,
    /// Whether the power menu shows Log Out, likewise.
    #[property(get)]
    pub(super) log_out_shown: Cell<bool>,
    /// Why Suspend is shown and cannot be chosen, or was refused when it
    /// was, as the person reads it; empty where nothing hinders it.
    #[property(get)]
    pub(super) suspend_hindrance: RefCell<String>,
    /// Why Restart is shown and cannot be chosen, likewise.
    #[property(get)]
    pub(super) restart_hindrance: RefCell<String>,
    /// Why Power Off is shown and cannot be chosen, likewise.
    #[property(get)]
    pub(super) power_off_hindrance: RefCell<String>,
    /// Why Log Out is shown and cannot be chosen, or was refused, likewise.
    #[property(get)]
    pub(super) log_out_hindrance: RefCell<String>,
    /// Whether the power menu is shown: where it shows anything.
    #[property(get)]
    pub(super) power_menu_shown: Cell<bool>,
    /// The output's level as its slider shows it, in percent, nought while
    /// it is muted; -1 where there is no default output.
    #[property(get)]
    pub(super) output_volume: Cell<i32>,
    /// Whether the output shows muted.
    #[property(get)]
    pub(super) output_muted: Cell<bool>,
    /// Whether the output's slider is shown: where there is a default output.
    #[property(get)]
    pub(super) output_shown: Cell<bool>,
    /// The icon of the output's slider, the button that mutes it.
    #[property(get)]
    pub(super) output_icon: RefCell<String>,
    /// The default output's name, empty where there is none.
    #[property(get)]
    pub(super) output_device: RefCell<String>,
    /// Whether the output's slider opens its menu of devices: where there
    /// is more than one to choose from.
    #[property(get)]
    pub(super) output_menu_enabled: Cell<bool>,
    /// The input's level as its slider shows it, in percent, nought while
    /// it is muted; -1 where there is no default input.
    #[property(get)]
    pub(super) input_volume: Cell<i32>,
    /// Whether the input shows muted.
    #[property(get)]
    pub(super) input_muted: Cell<bool>,
    /// Whether the input's slider is shown: where there is a default input and an app records.
    #[property(get)]
    pub(super) input_shown: Cell<bool>,
    /// The icon of the input's slider, the button that mutes it.
    #[property(get)]
    pub(super) input_icon: RefCell<String>,
    /// The default input's name, empty where there is none.
    #[property(get)]
    pub(super) input_device: RefCell<String>,
    /// Whether the input's slider opens its menu of devices: where there
    /// is more than one to choose from.
    #[property(get)]
    pub(super) input_menu_enabled: Cell<bool>,
    /// The top bar's icon of the volume: the output's level.
    #[property(get)]
    pub(super) volume_icon: RefCell<String>,
    /// Whether the top bar shows the volume: where the output's slider is.
    #[property(get)]
    pub(super) volume_shown: Cell<bool>,
    /// The Settings' desktop entry, where it is installed and D-Bus
    /// activatable: [`super::settings_entry`]'s, or a test's.
    #[property(get, construct_only)]
    pub(super) settings: RefCell<Option<gio::AppInfo>>,
    /// Do Not Disturb, as asked and told.
    pub(super) toggle: Cell<Toggle>,
    /// The brightness, as written and told.
    pub(super) slider: Cell<Slider>,
    /// What the power menu's owners said.
    pub(super) power: Cell<PowerMenu>,
    /// The apps whose work holds the session's end off.
    pub(super) holders: RefCell<Holders>,
    /// The sound, as written, asked and told.
    pub(super) sound: RefCell<Sound>,
    /// The outputs to choose from, each a `glib::BoxedAnyObject` of a
    /// device.
    pub(super) output_devices: gio::ListStore,
    /// The inputs to choose from, likewise.
    pub(super) input_devices: gio::ListStore,
    /// Whether the session manager's name has an owner, which is asked
    /// whether the machine may suspend and the session end.
    pub(super) manager: Cell<bool>,
    /// Whether the notification daemon's name has an owner, which alone is
    /// asked the state of Do Not Disturb.
    pub(super) notifications: Cell<bool>,
    /// The session bus, once reached.
    pub(super) session: RefCell<Option<gio::DBusConnection>>,
    /// The watches, the name owned and the signals followed.
    pub(super) following: RefCell<Option<super::Following>>,
}

impl Default for QuickSettings {
    fn default() -> Self {
        Self {
            brightness: Cell::new(-1),
            backlight: Cell::new(false),
            battery: Cell::new(-1),
            charging: Cell::new(false),
            battery_shown: Cell::new(false),
            power_icon: RefCell::new(atomos_shell_model::quick_settings::power_icon(None, false)),
            percentage: RefCell::default(),
            show_percentage: Cell::new(false),
            percentage_shown: Cell::new(false),
            do_not_disturb: Cell::new(false),
            notifications_reached: Cell::new(false),
            awake: RefCell::default(),
            application: glib::WeakRef::new(),
            can_suspend: Cell::new(false),
            can_restart: Cell::new(false),
            can_power_off: Cell::new(false),
            can_log_out: Cell::new(false),
            suspend_shown: Cell::new(false),
            restart_shown: Cell::new(false),
            power_off_shown: Cell::new(false),
            log_out_shown: Cell::new(false),
            suspend_hindrance: RefCell::default(),
            restart_hindrance: RefCell::default(),
            power_off_hindrance: RefCell::default(),
            log_out_hindrance: RefCell::default(),
            power_menu_shown: Cell::new(false),
            output_volume: Cell::new(-1),
            output_muted: Cell::new(false),
            output_shown: Cell::new(false),
            output_icon: RefCell::default(),
            output_device: RefCell::default(),
            output_menu_enabled: Cell::new(false),
            input_volume: Cell::new(-1),
            input_muted: Cell::new(false),
            input_shown: Cell::new(false),
            input_icon: RefCell::default(),
            input_device: RefCell::default(),
            input_menu_enabled: Cell::new(false),
            volume_icon: RefCell::default(),
            volume_shown: Cell::new(false),
            settings: RefCell::default(),
            toggle: Cell::default(),
            slider: Cell::default(),
            power: Cell::default(),
            holders: RefCell::default(),
            sound: RefCell::default(),
            output_devices: gio::ListStore::new::<glib::BoxedAnyObject>(),
            input_devices: gio::ListStore::new::<glib::BoxedAnyObject>(),
            manager: Cell::new(false),
            notifications: Cell::new(false),
            session: RefCell::default(),
            following: RefCell::default(),
        }
    }
}

impl QuickSettings {
    /// Whether the charge is to be shown beside the battery.
    fn set_show_percentage(&self, shown: bool) {
        self.show_percentage.set(shown);
        self.obj().shown_again();
    }

    /// The person asks for Do Not Disturb `on`.
    fn set_do_not_disturb(&self, on: bool) {
        self.obj().ask_do_not_disturb(on);
    }

    /// Whether the machine is kept awake: the inhibition is held.
    fn kept_awake(&self) -> bool {
        self.awake.borrow().is_some()
    }
}

#[glib::object_subclass]
impl ObjectSubclass for QuickSettings {
    const NAME: &'static str = "AtomosShellQuickSettings";
    type Type = super::QuickSettings;
}

#[glib::derived_properties]
impl ObjectImpl for QuickSettings {
    fn dispose(&self) {
        drop(self.following.take());
        // The component's end lets the inhibition go with the rest.
        drop(self.awake.take());
    }
}
