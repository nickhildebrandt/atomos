// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/dlg-prop.c`, `src/ui/properties.ui`; ported to
//! Rust as an `AdwDialog`, the date in the locale's form.
//!
//! The archive's properties: where it is, when it changed, its type, its
//! sizes, how well it compresses and how many files it holds (File Roller's
//! `src/dlg-prop.c` and `src/ui/properties.ui`). The date is the
//! locale's, not upstream's translatable pattern (upstream issue 74).

mod imp;

use std::path::PathBuf;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_archive_manager_model::format;
use atomos_archive_manager_model::reading::Archive;
use atomos_desktop_kit::file_manager;
use atomos_journal::message::archive_manager::ARCHIVE_MANAGER_NOT_OPENED;
use atomos_quantity_notation::{Count, Stored};

use crate::clock;

glib::wrapper! {
    /// The properties dialog.
    pub struct Properties(ObjectSubclass<imp::Properties>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl Properties {
    /// The properties of `archive`.
    #[must_use]
    pub fn new(archive: &Archive) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let folder = archive.path.parent().map_or_default(PathBuf::from);
        let name = archive
            .path
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        // The time the archive's file was read with, not looked up again
        // on the main thread (the rulebook, R12.4).
        let modified = archive.modified.map_or_default(clock::written);
        // The type the archive was read as, by its name where that agrees.
        let mime = format::by_name(&name)
            .map(|(found, _)| found)
            .filter(|found| found.format == archive.format)
            .or_else(|| archive.format.default_type())
            .map_or("", |found| found.mime);
        let uncompressed = archive.listing.total_size();
        // Upstream's ratio: what the files hold over the archive's size.
        #[expect(
            clippy::cast_precision_loss,
            reason = "a ratio shown with two decimals"
        )]
        let ratio = if uncompressed == 0 || archive.size == 0 {
            0.0
        } else {
            uncompressed as f64 / archive.size as f64
        };
        imp.file_group.set_title(&glib::markup_escape_text(&name));
        imp.location_row.set_subtitle(&folder.display().to_string());
        imp.date_row.set_subtitle(&modified);
        imp.type_row.set_subtitle(mime);
        let notation = atomos_desktop_kit::numbers::notation();
        imp.size_row
            .set_subtitle(&Stored(archive.size).exactly(&notation));
        imp.uncompressed_row
            .set_subtitle(&Stored(uncompressed).exactly(&notation));
        imp.ratio_row.set_subtitle(
            &format!("{ratio:.2}").replace('.', &atomos_desktop_kit::numbers::radix().to_string()),
        );
        imp.count_row.set_subtitle(
            &Count(u64::try_from(archive.listing.file_count()).unwrap_or(u64::MAX))
                .written(&notation),
        );
        imp.archive.replace(archive.path.clone());
        dialog
    }

    /// Shows the archive in its folder, in Files -- the app that opens
    /// folders --, by the kit's one way (`atomos_desktop_kit::file_manager`):
    /// the folder opened, the archive not yet marked in it (Files's port,
    /// roadmap M22.23); a failure is said in the journal.
    #[template_callback]
    fn open_location(&self) {
        let archive = gio::File::for_path(&*self.imp().archive.borrow());
        let parent = self.root().and_downcast::<gtk::Window>();
        glib::spawn_future_local(async move {
            let shown = file_manager::show_item(parent.as_ref(), &archive).await;
            shown.err().iter().for_each(unopened);
        });
    }
}

/// Says in the journal that the archive's folder could not be opened.
fn unopened(error: &file_manager::Error) {
    atomos_journal::say(
        atomos_journal::Priority::Warning,
        &ARCHIVE_MANAGER_NOT_OPENED,
        atomos_error::said(error),
    );
}
