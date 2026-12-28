// SPDX-License-Identifier: GPL-3.0-or-later

//! The delete dialog: every entry, the selected ones, or those whose names
//! match patterns (File Roller 44.8's `src/dlg-delete.c` and
//! `src/ui/delete.ui`). The selected entries are chosen where there are any,
//! and the Delete button has the focus, not a radio button (upstream issue
//! 130); where every entry is chosen, Cancel has it and Enter deletes
//! nothing. Under the choice it says that the deletion cannot be undone,
//! in the desktop's one sentence of a final act.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::answer::{self, Chosen};
use crate::messages;
use crate::window::operations::Which;

glib::wrapper! {
    /// The delete dialog.
    pub struct DeleteDialog(ObjectSubclass<imp::DeleteDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl DeleteDialog {
    /// A dialog that offers the selected entries where `selected`, and
    /// chooses them then.
    #[must_use]
    pub fn new(selected: bool) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.choice_group
            .set_description(Some(&messages::translated(messages::CANNOT_BE_UNDONE)));
        imp.selected_row.set_sensitive(selected);
        imp.selected_check.set_active(selected);
        // Every file is chosen where nothing is selected: Enter must not
        // empty the archive, so Cancel has the focus and nothing is the
        // default (the HIG on destructive actions).
        if !selected {
            dialog.set_default_widget(None::<&gtk::Widget>);
            dialog.set_focus(Some(&*imp.cancel_button));
        }
        answer::closes(&dialog, |dialog| &dialog.imp().answer);
        dialog
    }

    /// Shows the dialog over `parent`, and gives the choice where the
    /// person deletes, nothing where they close it.
    pub fn choose(&self, parent: &impl IsA<gtk::Widget>) -> Chosen<Which> {
        answer::asked(self, parent, |dialog| &dialog.imp().answer)
    }

    /// The choice the dialog shows now.
    #[must_use]
    pub fn choice(&self) -> Which {
        let imp = self.imp();
        if imp.selected_check.is_active() {
            Which::Selected
        } else if imp.pattern_check.is_active() {
            Which::Pattern(imp.pattern_entry.text().to_string())
        } else {
            Which::All
        }
    }

    /// Delete: closes the dialog and hands the choice on.
    #[template_callback]
    pub fn chosen(&self) {
        let choice = self.choice();
        self.imp().answer.give(Some(choice));
        self.close();
    }

    /// Cancel.
    #[template_callback]
    fn cancelled(&self) {
        self.close();
    }
}
