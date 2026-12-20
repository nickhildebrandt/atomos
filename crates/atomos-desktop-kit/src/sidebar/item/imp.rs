// SPDX-License-Identifier: Apache-2.0

//! The sidebar item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::sidebar::{SidebarSection, replaced};

/// The item's subclass: what a row shows, and where the item is.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::SidebarItem)]
pub struct SidebarItem {
    /// The row's title.
    #[property(get, set = Self::set_title, explicit_notify, nullable)]
    title: RefCell<Option<String>>,
    /// The line under the title, used sparingly.
    #[property(get, set = Self::set_subtitle, explicit_notify, nullable)]
    subtitle: RefCell<Option<String>>,
    /// The icon before the title, a symbolic icon's name.
    #[property(get, set = Self::set_icon_name, explicit_notify, nullable)]
    icon_name: RefCell<Option<String>>,
    /// The row's tooltip, in Pango markup.
    #[property(get, set = Self::set_tooltip, explicit_notify, nullable)]
    tooltip: RefCell<Option<String>>,
    /// Whether an underline in the title marks its access key.
    #[property(get, set = Self::set_use_underline, explicit_notify)]
    use_underline: Cell<bool>,
    /// Whether the item can be selected and activated.
    #[property(get, set = Self::set_enabled, explicit_notify, default = true)]
    enabled: Cell<bool>,
    /// Whether the item is shown.
    #[property(get, set = Self::set_visible, explicit_notify, default = true)]
    visible: Cell<bool>,
    /// The widget at the end of the row.
    #[property(get, set = Self::set_suffix, explicit_notify, nullable)]
    suffix: RefCell<Option<gtk::Widget>>,
    /// The section the item is in.
    #[property(get)]
    pub(super) section: glib::WeakRef<SidebarSection>,
    /// Its position in its section.
    pub(super) section_index: Cell<u32>,
}

impl Default for SidebarItem {
    fn default() -> Self {
        Self {
            title: RefCell::default(),
            subtitle: RefCell::default(),
            icon_name: RefCell::default(),
            tooltip: RefCell::default(),
            use_underline: Cell::new(false),
            enabled: Cell::new(true),
            visible: Cell::new(true),
            suffix: RefCell::default(),
            section: glib::WeakRef::new(),
            section_index: Cell::new(0),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for SidebarItem {
    const NAME: &'static str = "AtomosKitSidebarItem";
    type Type = super::SidebarItem;
}

#[glib::derived_properties]
impl ObjectImpl for SidebarItem {}

impl SidebarItem {
    /// Sets the title, said where it changed.
    fn set_title(&self, title: Option<String>) {
        if replaced(&self.title, title) {
            self.obj().notify_title();
        }
    }

    /// Sets the subtitle, said where it changed.
    fn set_subtitle(&self, subtitle: Option<String>) {
        if replaced(&self.subtitle, subtitle) {
            self.obj().notify_subtitle();
        }
    }

    /// Sets the icon, said where it changed.
    fn set_icon_name(&self, icon_name: Option<String>) {
        if replaced(&self.icon_name, icon_name) {
            self.obj().notify_icon_name();
        }
    }

    /// Sets the tooltip, said where it changed.
    fn set_tooltip(&self, tooltip: Option<String>) {
        if replaced(&self.tooltip, tooltip) {
            self.obj().notify_tooltip();
        }
    }

    /// Sets whether the title marks its access key, said where it changed.
    fn set_use_underline(&self, use_underline: bool) {
        if self.use_underline.replace(use_underline) != use_underline {
            self.obj().notify_use_underline();
        }
    }

    /// Sets whether the item can be used, said where it changed.
    fn set_enabled(&self, enabled: bool) {
        if self.enabled.replace(enabled) != enabled {
            self.obj().notify_enabled();
        }
    }

    /// Sets whether the item is shown, said where it changed.
    fn set_visible(&self, visible: bool) {
        if self.visible.replace(visible) != visible {
            self.obj().notify_visible();
        }
    }

    /// Sets the suffix, said where it changed.
    fn set_suffix(&self, suffix: Option<gtk::Widget>) {
        if replaced(&self.suffix, suffix) {
            self.obj().notify_suffix();
        }
    }
}
