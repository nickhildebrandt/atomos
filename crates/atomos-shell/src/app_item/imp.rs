// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The app item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The app item's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::AppItem)]
pub struct AppItem {
    /// Its desktop identifier, or a window's app identifier.
    #[property(get, construct_only)]
    pub(super) id: RefCell<String>,
    /// Its name as shown.
    #[property(get, construct_only)]
    pub(super) name: RefCell<String>,
    /// Its icon.
    #[property(get, construct_only)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// Whether a window of it is open: the dot under its icon.
    #[property(get, set = Self::set_running, explicit_notify)]
    pub(super) running: Cell<bool>,
    /// Whether the window with the focus is one of its.
    #[property(get, set = Self::set_focused, explicit_notify)]
    pub(super) focused: Cell<bool>,
    /// Its progress, 0 to 1.
    #[property(get, set = Self::set_progress, explicit_notify)]
    pub(super) progress: Cell<f64>,
    /// Whether its progress is shown.
    #[property(get, set = Self::set_progress_visible, explicit_notify)]
    pub(super) progress_visible: Cell<bool>,
    /// Its count as shown.
    #[property(get, set = Self::set_count_label, explicit_notify)]
    pub(super) count_label: RefCell<String>,
    /// Whether its count is shown.
    #[property(get, set = Self::set_count_visible, explicit_notify)]
    pub(super) count_visible: Cell<bool>,
    /// Whether it asks for attention.
    #[property(get, set = Self::set_urgent, explicit_notify)]
    pub(super) urgent: Cell<bool>,
    /// The window a program's row raises, by its number; 0 for an app,
    /// which is raised by its name.
    #[property(get, set)]
    pub(super) window: Cell<u32>,
}

impl Default for AppItem {
    fn default() -> Self {
        Self {
            id: RefCell::default(),
            name: RefCell::default(),
            icon: RefCell::default(),
            running: Cell::new(false),
            focused: Cell::new(false),
            progress: Cell::new(0.0),
            progress_visible: Cell::new(false),
            count_label: RefCell::default(),
            count_visible: Cell::new(false),
            urgent: Cell::new(false),
            window: Cell::new(0),
        }
    }
}

/// Sets a property's cell to `value`, notifying where it changed.
fn changed<T: Copy + PartialEq>(item: &AppItem, cell: &Cell<T>, value: T, name: &str) {
    if cell.replace(value) != value {
        item.obj().notify(name);
    }
}

impl AppItem {
    fn set_running(&self, running: bool) {
        changed(self, &self.running, running, "running");
    }

    fn set_focused(&self, focused: bool) {
        changed(self, &self.focused, focused, "focused");
    }

    fn set_progress(&self, progress: f64) {
        if (self.progress.replace(progress) - progress).abs() > f64::EPSILON {
            self.obj().notify("progress");
        }
    }

    fn set_progress_visible(&self, visible: bool) {
        changed(self, &self.progress_visible, visible, "progress-visible");
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "the setter's signature is the Properties derive's: it hands the value over"
    )]
    fn set_count_label(&self, label: String) {
        if self.count_label.replace(label.clone()) != label {
            self.obj().notify("count-label");
        }
    }

    fn set_count_visible(&self, visible: bool) {
        changed(self, &self.count_visible, visible, "count-visible");
    }

    fn set_urgent(&self, urgent: bool) {
        changed(self, &self.urgent, urgent, "urgent");
    }
}

#[glib::object_subclass]
impl ObjectSubclass for AppItem {
    const NAME: &'static str = "AtomosShellAppItem";
    type Type = super::AppItem;
}

#[glib::derived_properties]
impl ObjectImpl for AppItem {}
