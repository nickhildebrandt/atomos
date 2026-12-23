// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarm face's subclass.

use std::cell::{OnceCell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::motion;
use atomos_desktop_kit::selection::Selection;
use glib::prelude::*;
use glib::subclass::Signal;

use crate::alarm_item::AlarmItem;
use crate::alarm_service::AlarmService;
use crate::clock::Clock;

/// The alarm face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/alarm_face.ui")]
pub struct AlarmFace {
    /// The empty page or the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The list of alarms.
    #[template_child]
    pub(super) listbox: TemplateChild<gtk::ListBox>,
    /// The alarms, in the order they were added.
    pub(super) alarms: OnceCell<gio::ListStore>,
    /// The order of the list: by the alarms' times.
    pub(super) sorter: OnceCell<gtk::CustomSorter>,
    /// The clock they are shown by.
    pub(super) clock: OnceCell<Clock>,
    /// The alarm service, which holds them.
    pub(super) service: OnceCell<AlarmService>,
    /// Whether it selects, and how many of its items are selected.
    pub(super) selection: Selection,
    /// The toast that says when an alarm rings, and its alarm's
    /// identifier.
    pub(super) toast: RefCell<Option<(adw::Toast, String)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for AlarmFace {
    const NAME: &'static str = "AtomosClocksAlarmFace";
    type Type = super::AlarmFace;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        class.bind_template();
        class.install_action(
            "alarm.remove",
            Some(glib::VariantTy::STRING),
            |face, _, alarm| {
                face.remove(alarm.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for AlarmFace {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // An alarm started ringing.
                Signal::builder("ring")
                    .param_types([AlarmItem::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        motion::content(&self.stack);
    }
}

impl WidgetImpl for AlarmFace {}
impl BinImpl for AlarmFace {}
