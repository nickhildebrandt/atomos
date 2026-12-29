// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/dlg-extract.c`,
//! `src/ui/extract-dialog-options.ui`; ported to Rust as a dialog of its own,
//! the folder a row that opens `GtkFileDialog`.
//!
//! The extract dialog: where to, which entries, and how (File Roller's
//! `src/dlg-extract.c` with `src/ui/extract-dialog-options.ui`). Upstream
//! put its options under a `GtkFileChooserDialog`, which GTK 4.10
//! deprecated; here the folder is a row that opens `GtkFileDialog`, and
//! the options are the dialog's own (the porting specification, D10).

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::answer::{self, Chosen};
use crate::settings::keys;
use crate::window::operations::Which;

/// How the dialog offers the selected entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Nothing is selected: the row is off.
    Absent,
    /// Something is selected, every entry chosen at the start.
    Offered,
    /// Something is selected, and chosen at the start.
    Chosen,
}

/// What the person chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractChoice {
    /// The folder extracted into.
    pub destination: PathBuf,
    /// Which entries.
    pub which: Which,
    /// Whether the entries keep their folders.
    pub keep_structure: bool,
    /// Whether newer files there are left.
    pub skip_newer: bool,
}

glib::wrapper! {
    /// The extract dialog.
    pub struct ExtractDialog(ObjectSubclass<imp::ExtractDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl ExtractDialog {
    /// A dialog that extracts into `folder` by default, offers the
    /// selected entries as `selection` says, and starts its two switches
    /// where `settings` left them.
    #[must_use]
    pub fn new(folder: &Path, selection: Selection, settings: &gio::Settings) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        dialog.set_destination(folder);
        imp.selected_row
            .set_sensitive(selection != Selection::Absent);
        imp.selected_check
            .set_active(selection == Selection::Chosen);
        imp.keep_row
            .set_active(settings.boolean(keys::RECREATE_FOLDERS));
        imp.newer_row.set_active(settings.boolean(keys::SKIP_NEWER));
        answer::closes(&dialog, |dialog| &dialog.imp().answer);
        dialog
    }

    /// Shows the dialog over `parent`, and gives the choice where the
    /// person extracts, nothing where they close it.
    pub fn choose(&self, parent: &impl IsA<gtk::Widget>) -> Chosen<ExtractChoice> {
        answer::asked(self, parent, |dialog| &dialog.imp().answer)
    }

    /// Sets the folder extracted into.
    pub fn set_destination(&self, folder: &Path) {
        let imp = self.imp();
        imp.destination.replace(folder.to_owned());
        imp.destination_row
            .set_subtitle(&folder.display().to_string());
    }

    /// The choice the dialog shows now.
    #[must_use]
    pub fn choice(&self) -> ExtractChoice {
        let imp = self.imp();
        let which = if imp.selected_check.is_active() {
            Which::Selected
        } else if imp.pattern_check.is_active() {
            Which::Pattern(imp.pattern_entry.text().to_string())
        } else {
            Which::All
        };
        ExtractChoice {
            destination: imp.destination.borrow().clone(),
            which,
            keep_structure: imp.keep_row.is_active(),
            skip_newer: imp.newer_row.is_active(),
        }
    }

    /// Extract: closes the dialog and hands the choice on.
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

    /// Opens the folder chooser at the folder shown.
    #[template_callback]
    fn choose_folder(&self) {
        let folder = gio::File::for_path(&*self.imp().destination.borrow());
        let chooser = gtk::FileDialog::builder()
            .modal(true)
            .initial_folder(&folder)
            .build();
        let parent = self.root().and_downcast::<gtk::Window>();
        chooser.select_folder(
            parent.as_ref(),
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = dialog)]
                self,
                move |chosen| dialog.folder_chosen(chosen)
            ),
        );
    }

    /// Takes the folder a folder chooser chose; nothing where it was
    /// dismissed.
    pub fn folder_chosen(&self, chosen: Result<gio::File, glib::Error>) {
        if let Some(path) = chosen.ok().and_then(|folder| folder.path()) {
            self.set_destination(&path);
        }
    }
}
