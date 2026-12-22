// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine's own integration tests share: an error said whole, and
//! an entry's name read. The tests that open archives -- which need the
//! engine's reader, a program of its own -- are the reader's
//! (`crates/atomos-archive-reader/tests`).

use atomos_archive_manager_model::control::Limits;
use atomos_archive_manager_model::path::EntryPath;

/// What a test's failure says of an error: all of it.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// An entry path, read with the default limits.
pub(crate) fn entry_path(name: &str) -> EntryPath {
    EntryPath::read(name.as_bytes(), &Limits::default())
        .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
}
