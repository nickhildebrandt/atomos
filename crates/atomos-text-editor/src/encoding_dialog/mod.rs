// SPDX-License-Identifier: GPL-3.0-or-later

//! The encoding dialog: the character set the document is read in, chosen
//! from GtkSourceView's encodings, found by a search (GNOME Text Editor
//! 51.0's `EditorEncodingDialog` and `EditorEncodingModel`,
//! `src/editor-encoding-dialog.c`, `src/editor-encoding-model.c`).
//!
//! Choosing an encoding reads the document's file again in it, at once, as
//! upstream does; a document without a file keeps its text and is saved in
//! the encoding chosen. The mark follows the document's character set, which
//! the document tells when it changes (upstream adopted a detected encoding
//! without telling, so that the dialog showed a stale one, #873).
//!
//! The encodings are ordered by their names in the desktop's one order of
//! names (decision 0205; upstream compared their bytes).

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

/// GtkSourceView's encodings, ordered by their names in the desktop's one
/// order of names ([`atomos_matching::compare_names`], decision 0205).
#[must_use]
pub fn encodings() -> Vec<sourceview5::Encoding> {
    in_order_of_names(sourceview5::Encoding::all(), |encoding| {
        encoding.name().to_string()
    })
}

/// `items` in the one order of the names `name` gives them, two of one
/// name as they came. GtkSourceView names its encodings in the person's
/// language once for the process, so the order is a function of its own,
/// which its tests give names of their choosing.
fn in_order_of_names<T>(mut items: Vec<T>, name: impl Fn(&T) -> String) -> Vec<T> {
    items.sort_by(|one, other| atomos_matching::compare_names(&name(one), &name(other)));
    items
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

#[cfg(test)]
mod tests {
    use super::in_order_of_names;

    /// Verifies: R23.4. Technique: partition, names apart by case, accent
    /// and number, and one name twice. Oracle: specification (decision
    /// 0205 item 5: the lower case first, an accent beside its letter,
    /// numbers by their value; GLib's collation in the C locale would put
    /// `B` before `a`, `file10` before `file2` and `\u{C9}` last).
    #[test]
    fn the_encodings_are_in_the_desktop_s_one_order_of_names() {
        let named = ["b", "B", "a", "\u{C9}", "e", "file10", "file2", "a"];
        let items: Vec<(usize, &str)> = named.into_iter().enumerate().collect();
        let ordered = in_order_of_names(items, |(_, name)| (*name).to_owned());
        assert_eq!(
            ordered,
            [
                (2, "a"),
                (7, "a"),
                (0, "b"),
                (1, "B"),
                (4, "e"),
                (3, "\u{C9}"),
                (6, "file2"),
                (5, "file10"),
            ]
        );
    }
}
