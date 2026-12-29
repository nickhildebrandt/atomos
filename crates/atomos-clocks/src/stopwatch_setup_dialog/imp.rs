// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The stopwatch dialog's subclass.

use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;

/// The stopwatch dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/stopwatch_setup_dialog.ui")]
pub struct StopwatchSetupDialog {
    /// Add, or Done while it edits a stopwatch.
    #[template_child]
    pub(super) add_button: TemplateChild<gtk::Button>,
    /// The name.
    #[template_child]
    pub(super) name_entry: TemplateChild<adw::EntryRow>,
    /// The colour.
    #[template_child]
    pub(super) colour_row: TemplateChild<adw::ComboRow>,
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchSetupDialog {
    const NAME: &'static str = "AtomosClocksStopwatchSetupDialog";
    type Type = super::StopwatchSetupDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action("stopwatch-dialog.add", None, |dialog, _, _| {
            dialog.emit_by_name::<()>("done", &[]);
        });
        class.install_action("stopwatch-dialog.cancel", None, |dialog, _, _| {
            dialog.close();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for StopwatchSetupDialog {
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
                .activate_action("stopwatch-dialog.add", None)
                .unwrap_or_default()
        ));
        crate::colour::furnish(&self.colour_row);
    }
}

impl WidgetImpl for StopwatchSetupDialog {}
impl AdwDialogImpl for StopwatchSetupDialog {}
