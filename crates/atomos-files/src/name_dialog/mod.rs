// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-new-folder-dialog.c`,
//! `src/nautilus-rename-file-popover.c`; ported to Rust, a rename asked in a
//! dialog rather than a popover.
//!
//! The dialog a name is typed in: a new folder's, or a file's new name
//! (GNOME Files's `src/nautilus-new-folder-dialog.c` and
//! `src/nautilus-rename-file-popover.c`, with the checks of
//! `src/nautilus-filename-validator.c`, which the model ports).
//!
//! Renaming is a dialog here, not upstream's popover at the item: GTK's
//! list views give no item's place to point a popover at, and one way to
//! ask a name serves both (a person-visible departure, named in the
//! porting record). A name already taken is judged against the items
//! listed of the folder the name goes in, as upstream judges it, never by
//! a read of the disk: in Recent, Starred or a search, items of other
//! folders take no name.

mod imp;

use std::collections::BTreeMap;
use std::path::Path;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label;
use atomos_files_model::naming::{self, Subject};

use crate::item::Item;
use crate::messages::{self, translated};
use crate::window::Window;

glib::wrapper! {
    /// The dialog a name is typed in.
    pub struct NameDialog(ObjectSubclass<imp::NameDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Asks the name of a new folder in the folder `window` shows, and makes
/// it.
pub fn new_folder(window: &Window) {
    let shown = window.browser().and_then(|browser| browser.folder());
    let dialog = NameDialog::asking(window, true, None, shown.as_deref());
    dialog.set_title(&translated(messages::NEW_FOLDER));
    let imp = dialog.imp();
    imp.name_entry.set_title(&translated(messages::FOLDER_NAME));
    label::set_button(&*imp.accept_button, messages::CREATE, translated);
    imp.accepted
        .replace(Some(imp::Accepted(Box::new(glib::clone!(
            #[weak]
            window,
            move |name| window.create_folder(name)
        )))));
    dialog.present(Some(window));
}

/// Asks `item`'s new name, and renames it.
pub fn rename(window: &Window, item: &Item) {
    let folder = item.folder();
    let path = item.path();
    let dialog = NameDialog::asking(window, folder, Some(&item.name()), path.parent());
    dialog.set_title(&translated(if folder {
        messages::RENAME_FOLDER
    } else {
        messages::RENAME_FILE
    }));
    let imp = dialog.imp();
    imp.name_entry
        .set_title(&translated(messages::NEW_FILENAME));
    label::set_button(&*imp.accept_button, messages::RENAME, translated);
    let name = item.name();
    imp.name_entry.set_text(&name);
    let range = naming::stem(
        &name,
        if folder {
            Subject::Folder
        } else {
            Subject::File
        },
    );
    // The entry selects by characters, the model's range is in bytes.
    let characters = |end: usize| i32::try_from(name[..end].chars().count()).unwrap_or(-1);
    let (start, end) = (characters(range.start), characters(range.end));
    // The file, by its path: the item listed may be replaced by a reading
    // again of the folder while the person types.
    let renamed = item.path();
    imp.accepted
        .replace(Some(imp::Accepted(Box::new(glib::clone!(
            #[weak]
            window,
            move |name| window.rename_to(renamed.clone(), name)
        )))));
    // Selected once the entry has the focus, after the focus has selected
    // its whole text (`gtk-entry-select-on-focus`), once: the controller
    // goes with the selection, after the signal that called it.
    let focus = gtk::EventControllerFocus::new();
    focus.connect_enter(glib::clone!(
        #[weak(rename_to = entry)]
        imp.name_entry,
        move |focus| {
            let focus = focus.downgrade();
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                entry,
                move || {
                    entry.select_region(start, end);
                    if let Some(focus) = focus.upgrade() {
                        entry.remove_controller(&focus);
                    }
                }
            ));
        }
    ));
    imp.name_entry.add_controller(focus);
    dialog.present(Some(window));
}

impl NameDialog {
    /// A dialog of `window` that asks a name of a folder or a file in
    /// `within`, the names of the items listed there taken but `own`.
    fn asking(window: &Window, folder: bool, own: Option<&str>, within: Option<&Path>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.folder.set(folder);
        let items = window.browser().map(|browser| browser.items());
        let taken: BTreeMap<String, Subject> = items
            .iter()
            .flat_map(|items| {
                (0..items.n_items())
                    .filter_map(|position| items.item(position).and_downcast::<Item>())
            })
            .filter(|item| item.path().parent() == within)
            .filter(|item| Some(item.name().as_str()) != own)
            .map(|item| {
                let subject = if item.folder() {
                    Subject::Folder
                } else {
                    Subject::File
                };
                (item.name(), subject)
            })
            .collect();
        imp.taken.replace(taken);
        dialog
    }

    /// The name typed, without the white space around it, as upstream
    /// strips it.
    #[must_use]
    pub fn name(&self) -> String {
        self.imp().name_entry.text().trim().to_owned()
    }

    /// Judges the name typed: the button pressable only for a name that
    /// may be given, what is wrong with it or what to know of it said
    /// below it.
    fn judged(&self) {
        let imp = self.imp();
        let subject = if imp.folder.get() {
            Subject::Folder
        } else {
            Subject::File
        };
        let taken = imp.taken.borrow();
        let name = self.name();
        let verdict = naming::judge(&name, subject, &|candidate| taken.get(candidate).copied());
        imp.accept_button.set_sensitive(verdict.acceptable());
        let said = verdict.error.or(verdict.warning).map(translated);
        imp.feedback.set_label(said.as_deref().unwrap_or_default());
        imp.feedback_revealer.set_reveal_child(said.is_some());
        if verdict.error.is_some() {
            imp.name_entry.add_css_class("warning");
            imp.name_entry
                .update_state(&[gtk::accessible::State::Invalid(
                    gtk::AccessibleInvalidState::True,
                )]);
        } else {
            imp.name_entry.remove_css_class("warning");
            imp.name_entry.reset_state(gtk::AccessibleState::Invalid);
        }
    }

    /// Accepts the name, where it may be given, and closes; once: a second
    /// press as the dialog closes neither does the work again nor closes
    /// a dialog no longer presented.
    fn accept(&self) {
        let imp = self.imp();
        if !imp.accept_button.is_sensitive() {
            return;
        }
        let Some(accepted) = imp.accepted.take() else {
            return;
        };
        (accepted.0)(self.name());
        self.close();
    }
}
