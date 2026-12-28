// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Console ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-console/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Console's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: "\u{a9} 2019-2026 Zander Brown",
    authors: &["Zander Brown"],
};
