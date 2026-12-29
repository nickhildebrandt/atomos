// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-document-statistics.c`; ported to Rust, the
//! counting the model's and a document counted only while the panel shows it.
//!
//! What the properties panel counts of the visible document: its lines,
//! words and characters, kept current a second after each change
//! (GNOME Text Editor's `EditorDocumentStatistics`,
//! `src/editor-document-statistics.c`). The counting is the model's
//! (`atomos_text_editor_model::statistics`).
//!
//! The text is copied when a count starts, and counted on a thread of GIO's
//! pool in parts, between which a newer count stops the older one, as
//! upstream's cancellable did. Upstream counted every document whose
//! statistics were ever asked for after every change, shown or not; here a
//! document is counted only while the panel that shows the counts is open,
//! and once more when it opens after a change.

mod imp;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use atomos_text_editor_model::statistics::{Counter, Statistics as Counts};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::document::Document;

/// How long after a change the document is counted again (upstream's
/// `QUEUED_RELOAD_DELAY`).
pub const DELAY: Duration = Duration::from_millis(1000);

/// The bytes counted between two looks at the cancel flag.
const PART: usize = 64 * 1024;

glib::wrapper! {
    /// The counts of one document.
    pub struct Statistics(ObjectSubclass<imp::Statistics>);
}

impl Default for Statistics {
    fn default() -> Self {
        Self::new()
    }
}

impl Statistics {
    /// Statistics of no document: every count zero.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// The document counted, if any.
    #[must_use]
    pub fn document(&self) -> Option<Document> {
        self.imp().document.upgrade()
    }

    /// Counts `document` from now on, or nothing.
    pub fn set_document(&self, document: Option<&Document>) {
        let imp = self.imp();
        if let Some((old, handler)) = imp.changed.take()
            && let Some(old) = old.upgrade()
        {
            old.disconnect(handler);
        }
        imp.document.set(document);
        if let Some(document) = document {
            let handler = document.connect_changed(glib::clone!(
                #[weak(rename_to = statistics)]
                self,
                move |_| statistics.queue_reload()
            ));
            imp.changed.replace(Some((document.downgrade(), handler)));
        }
        imp.stale.set(true);
        self.reload();
    }

    /// Whether the counts are shown, and so kept current.
    #[must_use]
    pub fn active(&self) -> bool {
        self.imp().active.get()
    }

    /// Keeps the counts current while `active`; where the document changed
    /// while they were not shown, counts it now.
    pub fn set_active(&self, active: bool) {
        let imp = self.imp();
        imp.active.set(active);
        if active && imp.stale.get() {
            self.reload();
        }
    }

    /// Counts the document again a moment after a change, once however many
    /// changes come in that moment.
    pub fn queue_reload(&self) {
        let imp = self.imp();
        imp.stale.set(true);
        if !imp.active.get() || imp.queued.borrow().is_some() {
            return;
        }
        let source = glib::timeout_add_local_once(
            DELAY,
            glib::clone!(
                #[weak(rename_to = statistics)]
                self,
                move || {
                    statistics.imp().queued.replace(None);
                    statistics.reload();
                }
            ),
        );
        imp.queued.replace(Some(source));
    }

    /// Counts the document now, where the counts are shown; stops the count
    /// that runs. Without a document every count is zero.
    pub fn reload(&self) {
        let imp = self.imp();
        if let Some(source) = imp.queued.take() {
            source.remove();
        }
        // Ordering: Relaxed -- the cancel flag publishes no data: the count polls it, and
        // its result is judged by the generation on this thread.
        imp.cancel.borrow().store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        imp.cancel.replace(Arc::clone(&cancel));
        let generation = imp.generation.get().wrapping_add(1);
        imp.generation.set(generation);
        let Some(document) = self.document() else {
            imp.stale.set(false);
            self.apply(Counts::default());
            return;
        };
        if !imp.active.get() {
            return;
        }
        imp.stale.set(false);
        let (start, end) = document.bounds();
        let text = document.text(&start, &end, true).to_string();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = statistics)]
            self,
            async move {
                // GIO answers an error only for a count that panicked, and
                // `counted` does not: it divides the text at character
                // boundaries alone. A count stopped, or overtaken by a newer
                // one, is not shown.
                match gio::spawn_blocking(move || counted(&text, &cancel)).await {
                    Ok(Some(counts)) if statistics.imp().generation.get() == generation => {
                        statistics.apply(counts);
                    }
                    _ => {}
                }
            }
        ));
    }

    /// Shows `counts`, notifying each count that changed.
    fn apply(&self, counts: Counts) {
        let imp = self.imp();
        if imp.characters.replace(counts.characters) != counts.characters {
            self.notify_n_chars();
        }
        if imp.lines.replace(counts.lines) != counts.lines {
            self.notify_n_lines();
        }
        if imp.spaces.replace(counts.spaces) != counts.spaces {
            self.notify_n_spaces();
        }
        if imp.words.replace(counts.words) != counts.words {
            self.notify_n_words();
        }
        let printable = counts.printable();
        if imp.printable.replace(printable) != printable {
            self.notify_n_printable();
        }
    }
}

/// The counts of `text`, counted in parts of `PART` bytes, or `None`
/// where `cancel` was raised between two of them.
#[must_use]
pub fn counted(text: &str, cancel: &AtomicBool) -> Option<Counts> {
    let mut counter = Counter::new();
    let mut rest = text;
    while !rest.is_empty() {
        // Ordering: Relaxed -- a cancel flag that is only polled; on seeing it the count
        // returns and reads nothing the canceller wrote before setting it.
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let mut end = PART.min(rest.len());
        while !rest.is_char_boundary(end) {
            end += 1;
        }
        let (part, after) = rest.split_at(end);
        counter.feed(part);
        rest = after;
    }
    Some(counter.finish())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use atomos_text_editor_model::statistics::count;

    use super::{Counts, PART, counted};

    #[test]
    fn a_text_counted_in_parts_counts_as_a_whole() {
        // Multi-byte characters straddle every part's end, and a word runs
        // across them.
        let text = "\u{e9}t\u{e9} ".repeat(PART / 3) + "fin\n";
        assert_eq!(counted(&text, &AtomicBool::new(false)), Some(count(&text)));
    }

    #[test]
    fn an_empty_text_counts_nothing() {
        assert_eq!(
            counted("", &AtomicBool::new(false)),
            Some(Counts::default())
        );
    }

    #[test]
    fn a_raised_flag_stops_the_count() {
        assert_eq!(counted("text", &AtomicBool::new(true)), None);
    }
}
