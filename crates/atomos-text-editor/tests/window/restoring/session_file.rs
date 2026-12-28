// SPDX-License-Identifier: GPL-3.0-or-later

//! The session file a test of restoring lays and reads back: the drafts it
//! names, its pages and windows, written and read as the session keeps
//! them; and a draft no session names, as the session offers it.

use std::path::Path;
use std::str::FromStr as _;

use atomos_text_editor::recent::Recent;
use atomos_text_editor_model::session::{
    self as model, DraftId, Position, Selection, Size, State, Uri,
};
use gio::prelude::FileExt as _;

use crate::said;

/// The draft of the restored page with a file.
pub(super) const FIRST_DRAFT: &str = "11111111-1111-4111-8111-111111111111";
/// The draft of the restored page without a file.
pub(super) const PAGE_DRAFT: &str = "22222222-2222-4222-8222-222222222222";
/// The draft the session lists for the open popover.
pub(super) const LISTED_DRAFT: &str = "33333333-3333-4333-8333-333333333333";
/// A draft no page and no list names.
pub(super) const UNUSED_DRAFT: &str = "44444444-4444-4444-8444-444444444444";
/// The draft of a page whose file is gone.
pub(super) const MISSING_DRAFT: &str = "55555555-5555-4555-8555-555555555555";
/// The draft of a page without a file whose draft is gone.
pub(super) const NOTHING_DRAFT: &str = "66666666-6666-4666-8666-666666666666";
/// The draft of the only page of a window whose file is gone.
pub(super) const OTHER_DRAFT: &str = "77777777-7777-4777-8777-777777777777";
/// The draft of the restored page of the window in front.
pub(super) const SECOND_DRAFT: &str = "88888888-8888-4888-8888-888888888888";
/// A draft found beside a session file that cannot be read.
pub(super) const ORPHAN_DRAFT: &str = "99999999-9999-4999-8999-999999999999";
/// A draft of a file, listed by the session.
pub(super) const FILE_DRAFT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

/// What a session file that is no JSON holds.
pub(super) const BROKEN: &[u8] = b"{ broken";

/// Writes `contents` to `path`, its directory made first.
pub(super) fn written_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The address of `path` as the session keeps it.
pub(super) fn uri(path: &Path) -> Uri {
    Uri::from_str(&gio::File::for_path(path).uri())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The draft identifier `word`.
pub(super) fn draft(word: &str) -> DraftId {
    DraftId::from_str(word).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The position at `line` and `column`, from zero.
pub(super) const fn position_at(line: u32, column: u32) -> Position {
    Position { line, column }
}

/// A page of a session file: its file, its draft, its cursor, and whether
/// it is the one its window shows.
pub(super) fn kept_page(
    file: Option<&Path>,
    draft_id: &str,
    cursor: Position,
    active: bool,
) -> model::Page {
    model::Page {
        uri: file.map(uri),
        draft: draft(draft_id),
        encoding: None,
        language: None,
        selection: Selection {
            insert: cursor,
            bound: cursor,
        },
        active,
    }
}

/// A window of a session file of `pages`.
pub(super) fn kept_window(
    size: Option<Size>,
    active: bool,
    pages: Vec<model::Page>,
) -> model::Window {
    model::Window {
        size,
        maximised: false,
        active,
        folder: None,
        pages,
    }
}

/// Writes `state` as the session file under `directory`.
pub(super) fn write_state(directory: &Path, state: &State) {
    let json = state
        .json()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    written_file(&directory.join(model::FILE_NAME), &json);
}

/// The session file under `directory`, where it is there and read.
pub(super) fn read_state(directory: &Path) -> Option<State> {
    std::fs::read(directory.join(model::FILE_NAME))
        .ok()
        .and_then(|bytes| model::read(&bytes).ok())
}

/// Whether `offered` lists the draft `id` of `drafts`, which no session
/// names, unsaved and at when it was last changed: its index's
/// modification time, as its row says.
pub(super) fn offered_at_its_last_change(drafts: &Path, offered: &[Recent], id: &str) -> bool {
    let changed = std::fs::metadata(drafts.join(id).join(atomos_drafts::INDEX))
        .and_then(|found| found.modified())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .as_secs();
    offered.iter().any(|recent| {
        recent.draft_id().as_deref() == Some(id)
            && recent.is_modified()
            && recent
                .used()
                .is_some_and(|used| u64::try_from(used.to_unix()).ok() == Some(changed))
    })
}
