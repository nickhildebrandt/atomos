// SPDX-License-Identifier: GPL-3.0-or-later

//! What the System Monitor ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-system-monitor/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The System Monitor's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    // Upstream's about dialog's (`src/interface.cpp`).
    copyright: "Copyright \u{a9} 2001-2004 Kevin Vandersloot\nCopyright \u{a9} 2005-2007 Beno\u{ee}t Dejean\nCopyright \u{a9} 2011 Chris K\u{fc}hl",
    // Upstream's about dialog, its developers and then its artist.
    authors: &[
        "Kevin Vandersloot",
        "Erik Johnsson",
        "Jorgen Scheibengruber",
        "Beno\u{ee}t Dejean",
        "Paolo Borelli",
        "Karl Lattimer",
        "Chris K\u{fc}hl",
        "Robert Roth",
        "Stefano Facchini",
        "Jacob Barkdull",
        "Ond\u{159}ej M\u{ed}chal",
        "Baptiste Mille-Mathias",
    ],
};
