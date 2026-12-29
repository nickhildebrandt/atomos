// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-setup-dialog.vala`, `data/ui/timer-setup-dialog.ui`;
//! ported to Rust as gtk-rs's subclass, with a name and a colour.
//!
//! The timer dialog's subclass.

use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;

use crate::timer_setup::TimerSetup;

/// The timer dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/timer_setup_dialog.ui")]
pub struct TimerSetupDialog {
    /// The duration's group: shown for a new timer alone.
    #[template_child]
    pub(super) duration_group: TemplateChild<adw::PreferencesGroup>,
    /// The duration and the quick starts.
    #[template_child]
    pub(super) timer_setup: TemplateChild<TimerSetup>,
    /// Start, or Done while it edits a timer.
    #[template_child]
    pub(super) start_button: TemplateChild<gtk::Button>,
    /// The name.
    #[template_child]
    pub(super) name_entry: TemplateChild<adw::EntryRow>,
    /// The colour.
    #[template_child]
    pub(super) colour_row: TemplateChild<adw::ComboRow>,
}

#[glib::object_subclass]
impl ObjectSubclass for TimerSetupDialog {
    const NAME: &'static str = "AtomosClocksTimerSetupDialog";
    type Type = super::TimerSetupDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        TimerSetup::ensure_type();
        class.bind_template();
        class.install_action("timer-dialog.start", None, |dialog, _, _| {
            dialog.emit_by_name::<()>("done", &[]);
        });
        class.install_action("timer-dialog.cancel", None, |dialog, _, _| {
            dialog.close();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for TimerSetupDialog {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> =
            LazyLock::new(|| vec![Signal::builder("done").build()]);
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        // Enter in the name accepts the dialog as its button does, where
        // that is enabled. Set as the dialog's `default-widget`, the button
        // was not activated by the row's `activates-default` (libadwaita
        // 1.7.6, the window tests); the row's own signal is.
        self.name_entry.connect_entry_activated(glib::clone!(
            #[weak(rename_to = dialog)]
            self.obj(),
            move |_| dialog
                .activate_action("timer-dialog.start", None)
                .unwrap_or_default()
        ));
        self.obj().wire();
    }
}

impl WidgetImpl for TimerSetupDialog {}
impl AdwDialogImpl for TimerSetupDialog {}
