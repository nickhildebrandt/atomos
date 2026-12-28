// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Archive Manager ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-archive-manager/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Archive Manager's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: "\u{a9} 2001\u{2013}2023 Free Software Foundation, Inc.",
    // Its about dialog's developers and documenters
    // (`src/fr-application-menu.c`).
    authors: &["Paolo Bacchilega", "Alexander Kirillov", "Breda McColgan"],
};
