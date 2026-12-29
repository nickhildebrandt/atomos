// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-language-dialog.c`, `src/editor-window-actions.c`;
//! ported to Rust, only a person's choice remembered and Enter choosing among the recent
//! languages too.
//!
//! The language dialog: the document's type chosen from GtkSourceView's
//! languages, those last chosen first, found by a search (GNOME Text
//! Editor's `EditorLanguageDialog`, `src/editor-language-dialog.c`, opened by
//! `editor_window_actions_change_language_cb`,
//! `src/editor-window-actions.c`).
//!
//! The dialog follows the document's language while it is open, and a row
//! chosen sets it at once, as upstream's two-way binding did; the person
//! closes the dialog. The program remembers a language through the callback
//! [`choose`] takes, called only when the person chooses one, so that a
//! language GtkSourceView guesses better later is not pinned (upstream's
//! reason, which its binding defeated: the dialog following the document
//! persisted a guessed language too).
//!
//! The other languages are listed by their names in the desktop's one
//! order of names ([`atomos_matching::compare_names`], decision 0205),
//! where upstream took GtkSourceView's order, its language's collation;
//! two of one name stay in GtkSourceView's order, the sort being stable.
//!
//! Pressing Enter in the search chooses the first row shown, the languages
//! last chosen included (upstream looked only in the other group, so that a
//! search matching only a recent language chose nothing).

mod imp;
mod query;
pub mod row;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_gettext::Message;
use sourceview5::prelude::*;

use crate::document::Document;
use crate::messages::translated;
use row::Row;

pub use query::Query;

/// The title of the other languages' group, where some were chosen
/// before.
pub const OTHER_DOCUMENT_TYPES: Message = Message::new("Other Document Types");

/// The messages of the dialog's code; those of its interface definitions
/// are in `data/ui/language_dialog.ui`.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![OTHER_DOCUMENT_TYPES]
}

glib::wrapper! {
    /// The language dialog.
    pub struct LanguageDialog(ObjectSubclass<imp::LanguageDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl LanguageDialog {
    /// A dialog of GtkSourceView's languages that are not hidden, those of
    /// `recent` -- identifiers of the languages last chosen, the latest
    /// first -- in a group of their own above the others.
    #[must_use]
    pub fn new(recent: &[String]) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.fill(recent);
        dialog
    }

    /// Fills the lists: the recent languages, then plain text and every
    /// other language GtkSourceView shows.
    fn fill(&self, recent: &[String]) {
        let imp = self.imp();
        let manager = sourceview5::LanguageManager::default();
        let mut seen: Vec<String> = Vec::new();
        for identifier in recent {
            if seen.contains(identifier) {
                continue;
            }
            if let Some(language) = manager
                .language(identifier)
                .filter(|language| !language.is_hidden())
            {
                imp.recent_list_box.append(&Row::new(Some(&language)));
                seen.push(identifier.clone());
            }
        }
        let has_recent = !seen.is_empty();
        imp.recent_group.set_visible(has_recent);
        let title = if has_recent {
            translated(OTHER_DOCUMENT_TYPES)
        } else {
            String::new()
        };
        imp.group.set_title(&title);
        imp.list_box.append(&Row::new(None));
        let mut others: Vec<sourceview5::Language> = manager
            .language_ids()
            .iter()
            .filter(|identifier| {
                !seen
                    .iter()
                    .any(|known| known.as_str() == identifier.as_str())
            })
            .filter_map(|identifier| manager.language(identifier))
            .filter(|language| !language.is_hidden())
            .collect();
        others.sort_by(|one, other| atomos_matching::compare_names(&one.name(), &other.name()));
        for language in &others {
            imp.list_box.append(&Row::new(Some(language)));
        }
    }

    /// Makes `row` the chosen one, and says so where it changed.
    fn select(&self, row: &Row) {
        let imp = self.imp();
        if imp.selected.borrow().as_ref() == Some(row) {
            return;
        }
        if let Some(previous) = imp.selected.replace(Some(row.clone())) {
            previous.set_selected(false);
        }
        row.set_selected(true);
        self.notify_language();
    }

    /// A row was activated: its language is chosen.
    #[template_callback]
    fn row_activated(&self, row: &gtk::ListBoxRow) {
        if let Some(row) = row.downcast_ref::<Row>() {
            self.select(row);
        }
    }

    /// Shows the rows the search keeps, their groups where any is left, and
    /// the empty page where none is.
    #[template_callback]
    fn search_changed(&self, entry: &gtk::SearchEntry) {
        let imp = self.imp();
        let query = Query::new(&entry.text());
        let recent = filter(&imp.recent_list_box, &query);
        let other = filter(&imp.list_box, &query);
        imp.recent_group.set_visible(recent);
        imp.group.set_visible(other);
        imp.stack.set_visible_child_name(if recent || other {
            "document-languages-page"
        } else {
            "no-search-results-page"
        });
    }

    /// Enter in the search: the first row shown is chosen.
    #[template_callback]
    fn search_activated(&self, _entry: &gtk::SearchEntry) {
        if let Some(row) = self.imp().rows().into_iter().find(WidgetExt::is_visible) {
            WidgetExt::activate(&row);
        }
    }

    /// Escape in the search closes the dialog.
    #[template_callback]
    fn search_stopped(&self, _entry: &gtk::SearchEntry) {
        self.close();
    }
}

/// Shows the rows of `list` that `query` keeps, and says whether any is.
fn filter(list: &gtk::ListBox, query: &Query) -> bool {
    let rows = std::iter::successors(list.first_child(), WidgetExt::next_sibling)
        .filter_map(|widget| widget.downcast::<Row>().ok());
    let mut any = false;
    for row in rows {
        let kept = row.kept_by(query);
        row.set_visible(kept);
        any |= kept;
    }
    any
}

/// Opens the language dialog for `document` over `parent`: it follows the
/// document's language, and a row chosen becomes the document's at once and
/// is told to `chosen`, with which the program remembers the choice.
/// `recent` are the identifiers of the languages last chosen, the latest
/// first.
pub fn choose<F>(parent: &impl IsA<gtk::Widget>, document: &Document, recent: &[String], chosen: F)
where
    F: Fn(Option<&sourceview5::Language>) + 'static,
{
    let dialog = LanguageDialog::new(recent);
    dialog.set_language(document.language());
    // Set while the dialog follows the document, so that only a person's
    // choice is applied and remembered.
    let following = std::rc::Rc::new(std::cell::Cell::new(false));
    dialog.connect_language_notify(glib::clone!(
        #[weak]
        document,
        #[strong]
        following,
        move |dialog| {
            if following.get() {
                return;
            }
            let language = dialog.language();
            // The dialog follows the document, so that a row chosen is
            // another language than the document's. Plain text (`None`) is
            // a choice of its own, which no guess overrides.
            document.choose_language(language.as_ref());
            chosen(language.as_ref());
        }
    ));
    let follow = document.connect_language_notify(glib::clone!(
        #[weak]
        dialog,
        move |document| {
            following.set(true);
            dialog.set_language(document.language());
            following.set(false);
        }
    ));
    let follow = std::cell::Cell::new(Some(follow));
    dialog.connect_closed(glib::clone!(
        #[weak]
        document,
        move |_| {
            if let Some(handler) = follow.take() {
                document.disconnect(handler);
            }
        }
    ));
    dialog.present(Some(parent));
}
