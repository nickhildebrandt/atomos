// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-statusbar.c`; ported to Rust, the position empty
//! while the document loads.
//!
//! The status bar the window shows under its pages while Vim's keys are on
//! (GNOME Text Editor's `EditorStatusbar`, `src/editor-statusbar.c`):
//! Vim's command line and the keys of the command being typed, how much is
//! selected, and the cursor's line and column.
//!
//! The window shows it and calls [`Statusbar::bind_page`] with the page
//! shown, again when Vim's keys are switched on or off, as the page's Vim
//! input method changes then. The position is the page's "Ln %u, Col %u",
//! the column the visual one, a tab counted as its width, as upstream's
//! `position-label`; empty while the document loads.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::document::Document;
use crate::messages::{POSITION, filled};
use crate::page::Page;

glib::wrapper! {
    /// The status bar.
    pub struct Statusbar(ObjectSubclass<imp::Statusbar>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Statusbar {
    /// Binds Vim's texts to their labels, and the document's cursor and
    /// loading to the counts.
    fn wire(&self) {
        let imp = self.imp();
        imp.vim_bindings
            .bind("command-bar-text", &*imp.command_bar_text, "label")
            .sync_create()
            .build();
        imp.vim_bindings
            .bind("command-text", &*imp.command_text, "label")
            .sync_create()
            .build();
        imp.document_signals.connect_local(
            "cursor-moved",
            false,
            glib::clone!(
                #[weak(rename_to = bar)]
                self,
                #[upgrade_or]
                None,
                move |_| {
                    bar.cursor_moved();
                    None
                }
            ),
        );
        imp.document_signals.connect_notify_local(
            Some("loading"),
            glib::clone!(
                #[weak(rename_to = bar)]
                self,
                move |_, _| bar.cursor_moved()
            ),
        );
    }

    /// Shows `page`: its Vim texts, its selection and its position; nothing
    /// where there is no page.
    pub fn bind_page(&self, page: Option<&Page>) {
        let imp = self.imp();
        for label in [
            &*imp.command_bar_text,
            &*imp.command_text,
            &*imp.selection_count,
            &*imp.position,
        ] {
            label.set_label("");
        }
        imp.page.set(page);
        let document = page.map(Page::document);
        imp.vim_bindings
            .set_source(page.and_then(Page::vim).as_ref());
        imp.document_signals.set_target(document.as_ref());
        if document.is_some() {
            self.cursor_moved();
        }
    }

    /// The cursor moved or the loading ended: shows the selection's size
    /// and the cursor's position.
    fn cursor_moved(&self) {
        let imp = self.imp();
        let Some(page) = imp.page.upgrade() else {
            return;
        };
        let document = page.document();
        // A mirror: the counts are computed from the buffer's cursor and
        // selection, which no property carries.
        if document.loading() {
            imp.selection_count.set_label("");
            imp.position.set_label("");
            return;
        }
        imp.selection_count.set_label(
            &selection_size(&document).map_or_else(String::new, |size| size.to_string()),
        );
        let insert = document.iter_at_mark(&document.get_insert());
        let line = u32::try_from(insert.line()).unwrap_or(0).saturating_add(1);
        let column = page.view().visual_column(&insert).saturating_add(1);
        imp.position
            .set_label(&filled(POSITION, &[&line.to_string(), &column.to_string()]));
    }
}

/// How much is selected, as upstream counts it: the lines the selection
/// spans past its first, or the characters of a selection within one line;
/// `None` where that is nothing.
fn selection_size(document: &Document) -> Option<i32> {
    let (start, end) = document.selection_bounds()?;
    let size = if start.line() == end.line() {
        end.line_offset() - start.line_offset()
    } else {
        end.line() - start.line()
    };
    (size != 0).then_some(size)
}
