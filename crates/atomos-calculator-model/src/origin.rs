// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Calculator ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-calculator/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Calculator's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: "\u{a9} 1986\u{2013}2026 The Calculator authors",
    // The developers of upstream's about dialog, by name
    // (`src/gnome-calculator.vala`, `about_cb`).
    authors: &[
        "Robert Roth",
        "Robert Ancell",
        "Klaus Niederkr\u{fc}ger",
        "Robin Sonefors",
        "Rich Burridge",
    ],
};
