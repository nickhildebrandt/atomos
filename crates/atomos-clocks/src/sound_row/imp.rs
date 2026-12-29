// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/sound-chooser-row.vala`, `data/ui/sound-chooser-row.ui`;
//! ported to Rust as gtk-rs's subclass.
//!
//! The sound row's subclass.

use std::cell::RefCell;

use adw::subclass::prelude::*;
use glib::prelude::*;

use crate::sound_item::SoundItem;

/// The sound row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::SoundRow)]
#[template(file = "../../data/ui/sound_row.ui")]
pub struct SoundRow {
    /// The sound the row shows.
    ///
    /// A row a template builds has none while the template binds; a row
    /// made without one shows nothing.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<SoundItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for SoundRow {
    const NAME: &'static str = "AtomosClocksSoundRow";
    type Type = super::SoundRow;
    type ParentType = adw::ActionRow;

    fn class_init(class: &mut Self::Class) {
        SoundItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for SoundRow {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }
}

impl WidgetImpl for SoundRow {}
impl ListBoxRowImpl for SoundRow {}
impl PreferencesRowImpl for SoundRow {}
impl ActionRowImpl for SoundRow {}
