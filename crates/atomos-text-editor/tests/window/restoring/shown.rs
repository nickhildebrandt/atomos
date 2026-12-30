// SPDX-License-Identifier: GPL-3.0-or-later

//! What the windows of a test's session show: their pages and documents,
//! the file each page shows, the open popover's entries, the newest window
//! and where a mark stands.

use std::path::Path;

use adw::prelude::*;
use atomos_text_editor::application::Windows;
use atomos_text_editor::document::Document;
use atomos_text_editor::page::Page;
use atomos_text_editor::recent::Recent;
use atomos_text_editor::window::Window;

/// The pages of every window of `windows`.
pub(super) fn pages(windows: &Windows) -> Vec<Page> {
    windows.list().iter().flat_map(Window::pages).collect()
}

/// What each page of `windows` holds, for a wait that missed: whether its
/// document is being read or busy, how many characters it has, and whether
/// it is a draft.
pub(super) fn pages_said(windows: &Windows) -> String {
    pages(windows)
        .iter()
        .map(|page| {
            let document = page.document();
            format!(
                "[loading={} busy={} characters={} draft={}]",
                document.loading(),
                document.busy(),
                document.char_count(),
                document.is_draft()
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The document of `windows` whose draft is `draft_id`.
pub(super) fn of_draft(windows: &Windows, draft_id: &str) -> Option<Document> {
    pages(windows)
        .into_iter()
        .map(|page| page.document())
        .find(|document| document.draft_id() == draft_id)
}

/// The page of `windows` that shows `path`.
pub(crate) fn page_of_file(windows: &Windows, path: &Path) -> Option<Page> {
    let file = gio::File::for_path(path);
    pages(windows).into_iter().find(|page| {
        page.document()
            .file()
            .is_some_and(|shown| shown.equal(&file))
    })
}

/// The document of `windows` that shows `path`, read and not empty.
pub(crate) fn read_file(windows: &Windows, path: &Path) -> Option<Document> {
    page_of_file(windows, path)
        .map(|page| page.document())
        .filter(|document| !document.busy() && document.char_count() > 0)
}

/// The open popover's entries of the session of `windows`.
pub(super) fn listed_recents(windows: &Windows) -> Vec<Recent> {
    let recents = windows.session().recents();
    (0..recents.n_items())
        .filter_map(|index| recents.item(index).and_downcast::<Recent>())
        .collect()
}

/// The entry of the open popover of `windows` for `path`.
pub(super) fn listed_file(windows: &Windows, path: &Path) -> Option<Recent> {
    let file = gio::File::for_path(path);
    listed_recents(windows)
        .into_iter()
        .find(|recent| recent.file().is_some_and(|known| known.equal(&file)))
}

/// The newest window of `windows`.
pub(crate) fn newest(windows: &Windows) -> Window {
    windows
        .list()
        .pop()
        .unwrap_or_else(|| panic!("the session has no window"))
}

/// Where `mark` is in `document`: its line and its offset in the line,
/// from zero.
pub(super) fn mark_at(document: &Document, mark: &gtk::TextMark) -> (i32, i32) {
    let iter = document.iter_at_mark(mark);
    (iter.line(), iter.line_offset())
}
