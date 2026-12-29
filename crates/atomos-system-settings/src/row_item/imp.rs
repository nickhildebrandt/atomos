// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The row item's subclass: its properties, each told only where it
//! changes, so that a row bound to it is redrawn only where a value moved.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The row item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::RowItem)]
pub struct RowItem {
    /// What it is: `value`, `choice`, `toggles`, `link`, `switch`,
    /// `notice`, `level`, `picture`, `choices` or `volume`.
    #[property(get, set, construct_only)]
    pub(super) kind: RefCell<String>,
    /// Its title, translated, as markup.
    #[property(get, set = Self::set_title, explicit_notify)]
    pub(super) title: RefCell<String>,
    /// The line under it, translated, as markup; empty for none.
    #[property(get, set = Self::set_subtitle, explicit_notify)]
    pub(super) subtitle: RefCell<String>,
    /// The icon before it; empty for none.
    #[property(get, set = Self::set_icon_name, explicit_notify)]
    pub(super) icon_name: RefCell<String>,
    /// The value at its end, as markup; a picture's file; empty for none.
    #[property(get, set = Self::set_value, explicit_notify)]
    pub(super) value: RefCell<String>,
    /// The window's action it activates or stands for; empty for none.
    #[property(get, set, construct_only)]
    pub(super) action: RefCell<String>,
    /// The action's target: the state a choice stands for, the panel a
    /// link leads to, the device a volume is of.
    #[property(get, set, construct_only)]
    pub(super) target: RefCell<String>,
    /// The name of a toggles row's active toggle, or a choices row's entry
    /// chosen; `true` or `false` for a switch; empty for another kind.
    #[property(get, set = Self::set_active, explicit_notify)]
    pub(super) active: RefCell<String>,
    /// A toggles row's toggles' or a choices row's entries' names, in
    /// order; fixed with the item, as its kind is, and none for another
    /// kind.
    #[property(get, set, construct_only)]
    pub(super) names: RefCell<Vec<String>>,
    /// Their labels, translated, in the same order.
    #[property(get, set, construct_only)]
    pub(super) labels: RefCell<Vec<String>>,
    /// The action a volume's button activates; empty for another kind.
    #[property(get, set, construct_only)]
    pub(super) mute_action: RefCell<String>,
    /// Whether a volume is muted.
    #[property(get, set = Self::set_muted, explicit_notify)]
    pub(super) muted: Cell<bool>,
    /// A slider's lowest value: `-1` for a balance or a fade, nought for a
    /// level; its level then the share of the way from it to one.
    #[property(get, set, construct_only, minimum = -1.0, maximum = 0.0)]
    pub(super) lower: Cell<f64>,
    /// A level row's, a volume's or a slider's level, from 0 to 1.
    #[property(get, set = Self::set_level, explicit_notify, minimum = 0.0, maximum = 1.0)]
    pub(super) level: Cell<f64>,
}

impl RowItem {
    /// Sets the title; told only where it changes.
    fn set_title(&self, title: String) {
        if *self.title.borrow() != title {
            self.title.replace(title);
            self.obj().notify_title();
        }
    }

    /// Sets the subtitle; told only where it changes.
    fn set_subtitle(&self, subtitle: String) {
        if *self.subtitle.borrow() != subtitle {
            self.subtitle.replace(subtitle);
            self.obj().notify_subtitle();
        }
    }

    /// Sets the icon; told only where it changes.
    fn set_icon_name(&self, icon_name: String) {
        if *self.icon_name.borrow() != icon_name {
            self.icon_name.replace(icon_name);
            self.obj().notify_icon_name();
        }
    }

    /// Sets the value; told only where it changes.
    fn set_value(&self, value: String) {
        if *self.value.borrow() != value {
            self.value.replace(value);
            self.obj().notify_value();
        }
    }

    /// Sets the active toggle; told only where it changes.
    fn set_active(&self, active: String) {
        if *self.active.borrow() != active {
            self.active.replace(active);
            self.obj().notify_active();
        }
    }

    /// Sets whether a volume is muted; told only where it changes.
    fn set_muted(&self, muted: bool) {
        if self.muted.replace(muted) != muted {
            self.obj().notify_muted();
        }
    }

    /// Sets the level; told only where it changes.
    fn set_level(&self, level: f64) {
        if self.level.replace(level).to_bits() != level.to_bits() {
            self.obj().notify_level();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for RowItem {
    const NAME: &'static str = "AtomosSystemSettingsRowItem";
    type Type = super::RowItem;
}

#[glib::derived_properties]
impl ObjectImpl for RowItem {}
