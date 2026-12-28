// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Files ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-files/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Files's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: "\u{a9} 1999\u{2013}2026 The Files Authors",
    // Its about dialog's developers (`src/nautilus-application.c`,
    // `action_about`): The GNOME Project.
    authors: &["The GNOME Project"],
};
