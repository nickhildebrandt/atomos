// SPDX-License-Identifier: GPL-3.0-or-later

//! The new timer dialog's subclass.

use std::sync::LazyLock;

use adw::subclass::prelude::*;
use glib::prelude::*;
use glib::subclass::Signal;

use crate::timer_setup::TimerSetup;

/// The new timer dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/timer_setup_dialog.ui")]
pub struct TimerSetupDialog {
    /// The setup.
    #[template_child]
    pub(super) timer_setup: TemplateChild<TimerSetup>,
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
        self.obj().wire();
    }
}

impl WidgetImpl for TimerSetupDialog {}
impl AdwDialogImpl for TimerSetupDialog {}
