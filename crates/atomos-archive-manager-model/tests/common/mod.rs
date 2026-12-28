// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine's own integration tests share: an error said whole, and
//! an entry's name read. The tests that open archives -- which need the
//! engine's reader, a program of its own -- are the reader's
//! (`crates/atomos-archive-reader/tests`).

use atomos_archive::name::{Bounds, Form, Name};

/// What a test's failure says of an error: all of it.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// The member's name `name`, read normalised within the default bounds.
pub(crate) fn member_name(name: &str) -> Name {
    Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
        .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
}
