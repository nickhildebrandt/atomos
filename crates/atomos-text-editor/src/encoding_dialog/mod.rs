// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-encoding-dialog.c`, `src/editor-encoding-model.c`;
//! ported to Rust, the mark following the document's character set and the encodings sorted
//! as the person's language sorts them.
//!
//! The encoding dialog: the character set the document is read in, chosen
//! from GtkSourceView's encodings, found by a search (GNOME Text Editor's
//! `EditorEncodingDialog` and `EditorEncodingModel`,
//! `src/editor-encoding-dialog.c`, `src/editor-encoding-model.c`).
//!
//! Choosing an encoding reads the document's file again in it, at once, as
//! upstream does; a document without a file keeps its text and is saved in
//! the encoding chosen. The mark follows the document's character set, which
//! the document tells when it changes (upstream adopted a detected encoding
//! without telling, so that the dialog showed a stale one, #873).
//!
//! The encodings are ordered by their names as the person's language sorts
//! them (upstream compared their bytes).

mod imp;
pub mod row;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_READ;

use crate::document::Document;
use crate::language_dialog::Query;
use row::Row;

/// The action a row activates, with the character set it chooses.
const ACTION: &str = "document.encoding";

glib::wrapper! {
    /// The encoding dialog.
    pub struct EncodingDialog(ObjectSubclass<imp::EncodingDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// GtkSourceView's encodings, ordered by their names as the person's
/// language sorts them.
#[must_use]
pub fn encodings() -> Vec<sourceview5::Encoding> {
    let mut encodings: Vec<(glib::CollationKey, sourceview5::Encoding)> =
        sourceview5::Encoding::all()
            .into_iter()
            .map(|encoding| (glib::CollationKey::from(encoding.name()), encoding))
            .collect();
    encodings.sort_by(|(left, _), (right, _)| left.cmp(right));
    encodings
        .into_iter()
        .map(|(_, encoding)| encoding)
        .collect()
}

#[gtk::template_callbacks]
impl EncodingDialog {
    /// The dialog of `document`'s encoding.
    #[must_use]
    pub fn new(document: &Document) -> Self {
        glib::Object::builder()
            .property("document", document)
            .build()
    }

    /// Fills the list, marks the document's encoding, and follows it.
    fn fill(&self) {
        let imp = self.imp();
        let rows: Vec<Row> = encodings()
            .iter()
            .map(|encoding| Row::new(encoding, ACTION))
            .collect();
        for row in &rows {
            imp.list_box.append(row);
        }
        imp.rows.replace(rows);
        self.mark();
        let follow = self.document().connect_charset_notify(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_| dialog.mark()
        ));
        imp.follow.replace(Some(follow));
    }

    /// Marks the row of the document's character set.
    fn mark(&self) {
        let charset = self.document().charset();
        for row in self.imp().rows.borrow().iter() {
            row.set_selected(row.charset().eq_ignore_ascii_case(&charset));
        }
    }

    /// Reads the document again in `charset`, once a read or save that
    /// runs -- one begun by a key while the dialog is open -- has ended;
    /// a document without a file is saved in it.
    fn choose(&self, charset: &str) {
        let document = self.document();
        if document.file().is_none() {
            document.set_charset(charset.to_owned());
            return;
        }
        let charset = charset.to_owned();
        glib::spawn_future_local(async move {
            // Begun at once once the document is idle, the read is not
            // refused: a failure is the read's, which the document keeps and
            // its page shows (`Document::failure`), said to the journal here.
            document.until_idle().await;
            if let Err(error) = document.reload(Some(charset.as_str())).await {
                atomos_journal::say(
                    atomos_journal::Priority::Warning,
                    &TEXT_EDITOR_DOCUMENT_NOT_READ,
                    format_args!(
                        "{} could not be read again as {charset}: {}",
                        document.title(),
                        atomos_error::said(&error)
                    ),
                );
            }
        });
    }

    /// Shows the rows the search keeps, and the empty page where none is.
    #[template_callback]
    fn search_changed(&self, entry: &gtk::SearchEntry) {
        let imp = self.imp();
        let query = Query::new(&entry.text());
        let mut any = false;
        for row in imp.rows.borrow().iter() {
            let kept = row.kept_by(&query);
            row.set_visible(kept);
            any |= kept;
        }
        imp.group.set_visible(any);
        imp.stack
            .set_visible_child_name(if any { "encodings" } else { "empty" });
    }

    /// Enter in the search: the first row shown is chosen.
    #[template_callback]
    fn search_activated(&self, _entry: &gtk::SearchEntry) {
        let first = self
            .imp()
            .rows
            .borrow()
            .iter()
            .find(|row| row.is_visible())
            .cloned();
        if let Some(row) = first {
            WidgetExt::activate(&row);
        }
    }

    /// Escape in the search closes the dialog.
    #[template_callback]
    fn search_stopped(&self, _entry: &gtk::SearchEntry) {
        self.close();
    }
}

/// Opens the encoding dialog for `document` over `parent`.
pub fn choose(parent: &impl IsA<gtk::Widget>, document: &Document) {
    EncodingDialog::new(document).present(Some(parent));
}
