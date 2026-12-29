// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-new-archive-dialog.c`,
//! `src/ui/new-archive-dialog.ui`; ported to Rust as an `AdwDialog` without
//! encryption and volumes, a folder that cannot be written said at once.
//!
//! The new archive dialog: the archive's name, its type by its extension,
//! and its folder (File Roller's `src/fr-new-archive-dialog.c`). The
//! extension last chosen is offered first; a name already taken is asked
//! about before it is replaced; a folder the person may not write into is
//! said at once rather than when the first files are added.

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_archive_manager_model::format::{Format, TYPES};
use atomos_archive_manager_model::reading;
use atomos_desktop_kit::label;

use crate::answer::{self, Chosen};
use crate::messages::{self, filled, translated};
use crate::session::probe;

glib::wrapper! {
    /// The new archive dialog.
    pub struct NewArchive(ObjectSubclass<imp::NewArchive>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// The extension of each type a new archive can have, in the table's
/// order.
fn creatable() -> impl Iterator<Item = (&'static str, Format)> {
    TYPES
        .iter()
        .filter(|found| found.creatable)
        .filter_map(|found| {
            found
                .extensions
                .first()
                .map(|extension| (*extension, found.format))
        })
}

#[gtk::template_callbacks]
impl NewArchive {
    /// A dialog for an archive named `name` in `folder`, its extension
    /// `extension` where that is one of the types'.
    #[must_use]
    pub fn new(folder: &Path, name: &str, extension: &str) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let mut chosen = 0;
        for (index, (offered, _)) in creatable().enumerate() {
            imp.extensions.append(offered);
            if offered == extension {
                chosen = index;
            }
        }
        imp.extension_row
            .set_selected(u32::try_from(chosen).unwrap_or(0));
        imp.name_row.set_text(name);
        dialog.set_folder(folder);
        answer::closes(&dialog, |dialog| &dialog.imp().answer);
        dialog
    }

    /// Shows the dialog over `parent`, and gives the new archive's file and
    /// format where the person creates it, nothing where they close it.
    pub fn choose(&self, parent: &impl IsA<gtk::Widget>) -> Chosen<(PathBuf, Format)> {
        answer::asked(self, parent, |dialog| &dialog.imp().answer)
    }

    /// Sets the folder the archive goes into.
    pub fn set_folder(&self, folder: &Path) {
        let imp = self.imp();
        imp.folder.replace(folder.to_owned());
        imp.location_row.set_subtitle(&folder.display().to_string());
    }

    /// The extension chosen and its format.
    #[must_use]
    pub fn extension(&self) -> (&'static str, Format) {
        let selected = usize::try_from(self.imp().extension_row.selected()).unwrap_or(0);
        let offered: Vec<(&'static str, Format)> = creatable().collect();
        offered[selected.min(offered.len() - 1)]
    }

    /// The file the archive is written to: the name, the extension added
    /// where the name does not end in it.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        let imp = self.imp();
        let name = imp.name_row.text().to_string();
        let (extension, _) = self.extension();
        let named = if name.to_lowercase().ends_with(extension) {
            name
        } else {
            format!("{name}{extension}")
        };
        imp.folder.borrow().join(named)
    }

    /// Create: says a missing name, and looks at the folder off the main
    /// thread before going on.
    #[template_callback]
    pub fn chosen(&self) {
        let imp = self.imp();
        let heading = translated(messages::COULD_NOT_CREATE);
        if imp.name_row.text().trim().is_empty() {
            self.said(&heading, &translated(messages::NAME_MISSING));
            return;
        }
        let folder = imp.folder.borrow().clone();
        let path = self.path();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            async move {
                let (probed_folder, probed_path) = (folder.clone(), path.clone());
                let looked =
                    probe(move || (reading::may_write(&probed_folder), probed_path.exists())).await;
                dialog.looked(&folder, &path, looked.unwrap_or((false, false)));
            }
        ));
    }

    /// Goes on once the folder is looked at: says where the person may not
    /// write into it (or the look failed), asks before replacing a file,
    /// and hands the archive on.
    fn looked(&self, folder: &Path, path: &Path, (writable, taken): (bool, bool)) {
        let heading = translated(messages::COULD_NOT_CREATE);
        if !writable {
            self.said(&heading, &translated(messages::NO_PERMISSION_TO_CREATE));
            return;
        }
        if taken {
            let name = path
                .file_name()
                .map_or_default(|name| name.to_string_lossy().into_owned());
            let question = adw::AlertDialog::new(
                Some(&filled(messages::REPLACE_ARCHIVE, &[&name])),
                Some(&filled(
                    messages::REPLACE_ARCHIVE_DETAIL,
                    &[&folder.display().to_string()],
                )),
            );
            label::add_responses(
                &question,
                &[("cancel", messages::CANCEL), ("replace", messages::REPLACE)],
                translated,
            );
            question.set_response_appearance("replace", adw::ResponseAppearance::Destructive);
            question.set_default_response(Some("cancel"));
            question.set_close_response("cancel");
            question.connect_response(
                Some("replace"),
                glib::clone!(
                    #[weak(rename_to = dialog)]
                    self,
                    move |_, _| dialog.finish()
                ),
            );
            question.present(Some(self));
            return;
        }
        self.finish();
    }

    /// Closes the dialog and hands the archive on.
    fn finish(&self) {
        let path = self.path();
        let (_, format) = self.extension();
        self.imp().answer.give(Some((path, format)));
        self.close();
    }

    /// An alert over the dialog.
    fn said(&self, heading: &str, body: &str) {
        let alert = adw::AlertDialog::new(Some(heading), Some(body));
        label::add_responses(&alert, &[("close", messages::CLOSE)], translated);
        alert.present(Some(self));
    }

    /// Cancel.
    #[template_callback]
    fn cancelled(&self) {
        self.close();
    }

    /// Opens the folder chooser at the folder shown.
    #[template_callback]
    fn choose_folder(&self) {
        let folder = gio::File::for_path(&*self.imp().folder.borrow());
        let chooser = gtk::FileDialog::builder()
            .title(translated(messages::NEW_ARCHIVE_TITLE))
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
            self.set_folder(&path);
        }
    }
}
