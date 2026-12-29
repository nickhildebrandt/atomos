// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-ringing-panel.vala`, `data/ui/alarm-ringing-panel.ui`;
//! ported to Rust as gtk-rs's subclass.
//!
//! The ringing page's subclass.

use std::cell::{OnceCell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use glib::prelude::*;
use glib::subclass::Signal;

use crate::alarm_item::AlarmItem;

/// The ringing page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::RingingPanel)]
#[template(file = "../../data/ui/ringing_panel.ui")]
pub struct RingingPanel {
    /// The button that stops the alarm.
    #[template_child]
    pub(super) stop_button: TemplateChild<gtk::Button>,
    /// The button that snoozes it.
    #[template_child]
    pub(super) snooze_button: TemplateChild<gtk::Button>,
    /// The alarm that rings.
    #[property(get, set = Self::set_item, nullable)]
    pub(super) item: RefCell<Option<AlarmItem>>,
    /// The item's signals the page follows.
    pub(super) signals: OnceCell<glib::SignalGroup>,
}

impl RingingPanel {
    /// Shows an alarm, or none.
    fn set_item(&self, item: Option<AlarmItem>) {
        self.item.replace(item);
        self.obj().follow();
    }
}

#[glib::object_subclass]
impl ObjectSubclass for RingingPanel {
    const NAME: &'static str = "AtomosClocksRingingPanel";
    type Type = super::RingingPanel;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        AlarmItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for RingingPanel {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> =
            LazyLock::new(|| vec![Signal::builder("dismiss").build()]);
        SIGNALS.as_ref()
    }
}

impl WidgetImpl for RingingPanel {}
impl BinImpl for RingingPanel {}
