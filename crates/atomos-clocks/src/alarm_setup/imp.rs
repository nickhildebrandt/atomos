// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-setup-dialog.vala`, `data/ui/alarm-setup-dialog.ui`,
//! `src/widgets.vala`; ported to Rust as gtk-rs's subclass, the AM/PM toggle the template's
//! button and a colour row added.
//!
//! The alarm dialog's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_model::alarm::Alarm;
use atomos_clocks_model::clock_face::Period;
use atomos_desktop_kit::motion;
use glib::subclass::Signal;

use crate::clock::Clock;
use crate::day_picker_row::DayPickerRow;
use crate::sound_chooser::SoundChooser;

/// The alarm dialog's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::AlarmSetup)]
#[template(file = "../../data/ui/alarm_setup.ui")]
pub struct AlarmSetup {
    /// "Add", or "Done" while editing.
    #[template_child]
    pub(super) ok_button: TemplateChild<gtk::Button>,
    /// The banner that says the time is taken.
    #[template_child]
    pub(super) banner: TemplateChild<adw::Banner>,
    /// The fields of the time, kept left to right.
    #[template_child]
    pub(super) time_box: TemplateChild<gtk::Box>,
    /// The hour.
    #[template_child]
    pub(super) h_spinbutton: TemplateChild<gtk::SpinButton>,
    /// The minute.
    #[template_child]
    pub(super) m_spinbutton: TemplateChild<gtk::SpinButton>,
    /// The toggle of the half of the day, in the 12-hour format.
    #[template_child]
    pub(super) period_button: TemplateChild<gtk::Button>,
    /// Its two labels.
    #[template_child]
    pub(super) period_stack: TemplateChild<gtk::Stack>,
    /// The first half's name.
    #[template_child]
    pub(super) am_label: TemplateChild<gtk::Label>,
    /// The second half's name.
    #[template_child]
    pub(super) pm_label: TemplateChild<gtk::Label>,
    /// The days.
    #[template_child]
    pub(super) repeats: TemplateChild<DayPickerRow>,
    /// The name.
    #[template_child]
    pub(super) name_entry: TemplateChild<adw::EntryRow>,
    /// The colour.
    #[template_child]
    pub(super) colour_row: TemplateChild<adw::ComboRow>,
    /// The row that opens the sound chooser.
    #[template_child]
    pub(super) sound_row: TemplateChild<adw::ActionRow>,
    /// The chosen sound's name.
    #[template_child]
    pub(super) sound_label: TemplateChild<gtk::Label>,
    /// How long it rings.
    #[template_child]
    pub(super) ring_duration: TemplateChild<adw::ComboRow>,
    /// How long a snooze lasts.
    #[template_child]
    pub(super) snooze_duration: TemplateChild<adw::ComboRow>,
    /// The group of "Remove Alarm", shown while editing.
    #[template_child]
    pub(super) delete_group: TemplateChild<adw::PreferencesGroup>,
    /// The sound chooser.
    #[template_child]
    pub(super) sound_chooser: TemplateChild<SoundChooser>,
    /// The alarm edited, or a new one: its identifier and what the dialog
    /// does not show.
    pub(super) alarm: RefCell<Alarm>,
    /// The other alarms, which the time may not take.
    pub(super) others: RefCell<Vec<Alarm>>,
    /// The half of the day, in the 12-hour format.
    pub(super) period: Cell<Option<Period>>,
    /// The clock that sets the alarm.
    #[property(get, set, construct_only)]
    pub(super) clock: OnceCell<Clock>,
}

impl Default for AlarmSetup {
    fn default() -> Self {
        Self {
            ok_button: TemplateChild::default(),
            banner: TemplateChild::default(),
            time_box: TemplateChild::default(),
            h_spinbutton: TemplateChild::default(),
            m_spinbutton: TemplateChild::default(),
            period_button: TemplateChild::default(),
            period_stack: TemplateChild::default(),
            am_label: TemplateChild::default(),
            pm_label: TemplateChild::default(),
            repeats: TemplateChild::default(),
            name_entry: TemplateChild::default(),
            colour_row: TemplateChild::default(),
            sound_row: TemplateChild::default(),
            sound_label: TemplateChild::default(),
            ring_duration: TemplateChild::default(),
            snooze_duration: TemplateChild::default(),
            delete_group: TemplateChild::default(),
            sound_chooser: TemplateChild::default(),
            alarm: RefCell::new(Alarm::new(String::new(), 0, 0)),
            others: RefCell::default(),
            period: Cell::default(),
            clock: OnceCell::new(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for AlarmSetup {
    const NAME: &'static str = "AtomosClocksAlarmSetup";
    type Type = super::AlarmSetup;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        DayPickerRow::ensure_type();
        SoundChooser::ensure_type();
        class.bind_template();
        class.install_action("setup.cancel", None, |dialog, _, _| {
            dialog.close();
        });
        class.install_action("setup.add", None, |dialog, _, _| {
            dialog.emit_by_name::<()>("done", &[]);
        });
        class.install_action("setup.remove", None, |dialog, _, _| {
            dialog.emit_by_name::<()>("removed", &[]);
        });
        class.install_action("setup.toggle-period", None, |dialog, _, _| {
            dialog.toggle_period();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for AlarmSetup {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // The alarm is to be added, or its edit kept.
                Signal::builder("done").build(),
                // The edited alarm is to be removed.
                Signal::builder("removed").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        motion::instant(&self.period_stack);
    }
}

impl WidgetImpl for AlarmSetup {}
impl AdwDialogImpl for AlarmSetup {}
