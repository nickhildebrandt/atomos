// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Document Scanner ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-document-scanner/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Document Scanner's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    // Upstream's about dialog's (`src/app-window.vala`).
    copyright: "Copyright \u{a9} 2009-2018 Canonical Ltd.",
    // Upstream's about dialog's developers.
    authors: &["Robert Ancell"],
};
