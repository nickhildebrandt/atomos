// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-properties-panel.c`; ported to Rust, the location
//! row through GTK's file launcher and a failure said in an alert.
//!
//! The properties panel: the visible page's file, language, encoding, line
//! ends and indentation, and its document's counts, beside the text or
//! below it (GNOME Text Editor's `EditorPropertiesPanel`,
//! `src/editor-properties-panel.c` and `.ui`).
//!
//! The location row opens the file's folder in Files, by the kit's one way
//! (`atomos_desktop_kit::file_manager`): upstream asked the file manager's
//! D-Bus interface, which no program of atomos serves yet, to show the file
//! marked in it. A failure is said in an alert over the window, as a
//! failed print is, where upstream only logged it. The counts are kept
//! current only while the panel is shown.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label;
use atomos_gettext::Message;
use atomos_journal::message::text_editor::TEXT_EDITOR_FOLDER_NOT_SHOWN;

use crate::messages::{self, translated};

/// The folder of the document could not be shown (new in the port:
/// upstream only logged it).
pub const OPEN_FOLDER_FAILED: Message = Message::new("The folder could not be opened");

glib::wrapper! {
    /// The properties panel.
    pub struct Panel(ObjectSubclass<imp::Panel>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for Panel {
    fn default() -> Self {
        Self::new()
    }
}

impl Panel {
    /// A panel that shows no page.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Hears whether the folder can be opened, and keeps the counts current
    /// while the panel is shown.
    fn follow(&self) {
        let properties = self.imp().properties.get();
        properties.connect_can_open_notify(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_| panel.show_can_open()
        ));
        self.show_can_open();
        self.connect_map(|panel| panel.properties().statistics().set_active(true));
        self.connect_unmap(|panel| panel.properties().statistics().set_active(false));
    }

    /// Enables the location row's action where the document has a file,
    /// and dims its mark where it has not.
    //
    // A mirror, not a binding: an action's enabled state is no property,
    // and `dim-label` is one style class among the image's (upstream's own
    // work-around for the disabled row's grey subtitle).
    fn show_can_open(&self) {
        let can_open = self.imp().properties.can_open();
        self.action_set_enabled("panel.open-folder", can_open);
        let image = &self.imp().open_image;
        if can_open {
            image.remove_css_class("dim-label");
        } else {
            image.add_css_class("dim-label");
        }
    }

    /// Opens the document's folder; says a failure in an alert and to the
    /// journal.
    async fn open_folder(&self) {
        let window = self.root().and_downcast::<gtk::Window>();
        let result = self.properties().open_folder(window.as_ref()).await;
        if let Err(error) = result {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_FOLDER_NOT_SHOWN,
                format_args!(
                    "the folder of a document could not be opened: {}",
                    atomos_error::said(&error)
                ),
            );
            let dialog = adw::AlertDialog::new(
                Some(&translated(OPEN_FOLDER_FAILED)),
                Some(&error.to_string()),
            );
            label::add_responses(&dialog, &[("close", messages::CLOSE)], translated);
            dialog.present(Some(self));
        }
    }
}
