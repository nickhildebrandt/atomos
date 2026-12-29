// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the session knows of one open window: its documents in their
//! order, the one it shows, whether it is in front, and the folder its
//! folder pane shows -- what the session file keeps of a window, without
//! the window (upstream's `EditorSession` read them from its
//! `EditorWindow`s, with their size, which the compositor keeps here,
//! decision 0361).
//!
//! The view makes one per window and keeps it current by bindings
//! (R4.3): its documents are a map of the window's tabs, its other
//! properties bound to the window's own. The session reads it as it writes
//! its file and as the window closes, and follows its documents, whose
//! changes refill the open popover.

mod imp;

use gio::prelude::*;

use crate::document::Document;

glib::wrapper! {
    /// What the session knows of one open window.
    pub struct WindowState(ObjectSubclass<imp::WindowState>);
}

impl WindowState {
    /// The state of a window that shows `documents`, a list of
    /// [`Document`]s in the window's order.
    #[must_use]
    pub fn new(documents: &impl IsA<gio::ListModel>) -> Self {
        glib::Object::builder()
            .property("documents", documents.as_ref())
            .build()
    }

    /// The window's documents, in its order.
    #[must_use]
    pub fn shown(&self) -> Vec<Document> {
        let documents = self.documents();
        (0..documents.n_items())
            .filter_map(|index| documents.item(index).and_downcast::<Document>())
            .collect()
    }
}
