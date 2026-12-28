// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Settings ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-system-settings/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Settings's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    // As upstream's about dialog (`shell/cc-application.c`) states it:
    // "© 1998", and the metainfo's developer, "The GNOME Project",
    // whom it names as its authors.
    copyright: "Copyright 1998 The GNOME Project",
    authors: &["The GNOME Project"],
};
