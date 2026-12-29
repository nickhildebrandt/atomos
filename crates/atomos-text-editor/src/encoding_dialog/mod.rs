// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-encoding-dialog.c`, `src/editor-encoding-model.c`;
//! ported to Rust, the mark following the document's character set and the encodings sorted
//! as the person's language sorts them.
//!
//! The encoding dialog: the document's file read again in an encoding the
//! person chooses, found by a search (GNOME Text Editor's
//! `EditorEncodingDialog` and `EditorEncodingModel`,
//! `src/editor-encoding-dialog.c`, `src/editor-encoding-model.c`), titled
//! for its one act, "Reopen With Encoding": the encoding a document is
//! saved in is chosen in Save As alone.
//!
//! The encodings are the model's ([`encoding::OFFERED`]), each named as a
//! person knows it, its region and then its registered name ("Western
//! European (Windows-1252)"), ordered by those names as the person's
//! language sorts them ([`encodings`]; upstream compared their bytes, and
//! its properties panel listed GtkSourceView's in another order). The mark
//! follows the document's character set, which the document tells when it
//! changes (upstream adopted a detected encoding without telling, so that
//! the dialog showed a stale one, #873).
//!
//! Choosing an encoding reads the file again in it, once the person has
//! agreed to set the document's changes aside where it has any
//! ([`crate::consent::ask`]; upstream read at once and lost them, which its
//! later 9383f5c mends); a document without a file has nothing to read,
//! and the dialog is not offered for it.

mod imp;
pub mod row;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_gettext::Message;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_READ;
use atomos_text_editor_model::encoding::{self, Encoding, Region};

use crate::document::Document;
use crate::language_dialog::Query;
use crate::messages::{filled, translated};
use row::Row;

/// The action a row activates, with the character set it chooses.
const ACTION: &str = "document.encoding";

/// An encoding's name as the person reads it: `%s` its region, then its
/// registered name.
pub const NAMED: Message = Message::new("%s (%s)");

/// The name of `region`'s encodings, untranslated.
const fn region_name(region: Region) -> Message {
    Message::new(match region {
        Region::Unicode => "Unicode",
        Region::WesternEuropean => "Western European",
        Region::CentralEuropean => "Central European",
        Region::MalteseAndEsperanto => "Maltese and Esperanto",
        Region::Baltic => "Baltic",
        Region::Nordic => "Nordic",
        Region::CelticLanguages => "Celtic Languages",
        Region::SouthEasternEuropean => "South-Eastern European",
        Region::Cyrillic => "Cyrillic",
        Region::Russian => "Russian",
        Region::Ukrainian => "Ukrainian",
        Region::Greek => "Greek",
        Region::Turkish => "Turkish",
        Region::Hebrew => "Hebrew",
        Region::HebrewVisual => "Hebrew, Visual Order",
        Region::Arabic => "Arabic",
        Region::Armenian => "Armenian",
        Region::Georgian => "Georgian",
        Region::Thai => "Thai",
        Region::Vietnamese => "Vietnamese",
        Region::Japanese => "Japanese",
        Region::ChineseSimplified => "Chinese Simplified",
        Region::ChineseTraditional => "Chinese Traditional",
        Region::Korean => "Korean",
    })
}

/// `encoding`'s name as the person reads it: its region in their language,
/// then its registered name ("Western European (Windows-1252)").
#[must_use]
pub fn name(encoding: &Encoding) -> String {
    filled(
        NAMED,
        &[
            &translated(region_name(encoding.region)),
            encoding.registered,
        ],
    )
}

/// The name of the encoding of the character set `charset`, as [`name`]
/// says it; a character set not offered by its own name.
#[must_use]
pub fn name_of(charset: &str) -> String {
    encoding::find(charset).map_or_else(|| charset.to_owned(), |encoding| name(&encoding))
}

/// The offered encodings, each with its name, ordered by their names in the
/// desktop's one order of names ([`atomos_matching::compare_names`],
/// decision 0205), a number by its value ("ISO-8859-4" before
/// "ISO-8859-13"): the one order of the encodings wherever they are listed.
#[must_use]
pub fn encodings() -> Vec<(Encoding, String)> {
    in_order_of_names(
        encoding::OFFERED
            .iter()
            .map(|encoding| (*encoding, name(encoding)))
            .collect(),
        |(_, shown)| shown.clone(),
    )
}

/// `items` ordered by the name each has, in the desktop's one order of
/// names.
fn in_order_of_names<T>(mut items: Vec<T>, name: impl Fn(&T) -> String) -> Vec<T> {
    items.sort_by(|one, other| atomos_matching::compare_names(&name(one), &name(other)));
    items
}

/// The messages of the encodings' names, for the translation template.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut messages = vec![NAMED];
    for encoding in encoding::OFFERED {
        let name = region_name(encoding.region);
        if !messages.contains(&name) {
            messages.push(name);
        }
    }
    messages
}

/// What a message of the dialog's placeholders stand for, said to its
/// translator.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    (message == NAMED).then_some(
        "translators: the first %s is replaced with the languages an encoding is made for, such as \u{201c}Western European\u{201d}, the second %s with its registered name, such as \u{201c}Windows-1252\u{201d}",
    )
}

glib::wrapper! {
    /// The encoding dialog.
    pub struct EncodingDialog(ObjectSubclass<imp::EncodingDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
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
            .map(|(encoding, shown)| Row::new(encoding.charset, shown, ACTION))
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

    /// Reads the document again in `charset`, once the person has agreed
    /// to set its changes aside where it has any, and once a read or save
    /// that runs -- one begun by a key while the dialog is open -- has
    /// ended.
    fn choose(&self, charset: &str) {
        let dialog = self.clone();
        let charset = charset.to_owned();
        glib::spawn_future_local(async move {
            let document = dialog.document();
            let Some(consent) =
                crate::consent::ask(&dialog, &document, crate::consent::REOPEN).await
            else {
                return;
            };
            // Begun at once once the document is idle, the read is not
            // refused: a failure is the read's, which the document keeps and
            // its page shows (`Document::failure`), said to the journal here.
            document.until_idle().await;
            if let Err(error) = document.reload(consent, Some(charset.as_str())).await {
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
