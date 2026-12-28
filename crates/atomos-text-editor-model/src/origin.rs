// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Text Editor ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-text-editor/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Text Editor's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: "\u{a9} 2020-2025 Christian Hergert, et al.",
    authors: &UPSTREAM_AUTHORS,
};

/// Upstream's developers, designers and documenters, as its
/// about dialog lists them, in its order, each once
/// (`src/editor-application-actions.c`).
const UPSTREAM_AUTHORS: [&str; 13] = [
    "Christian Hergert",
    "Christopher Davis",
    "G\u{fc}nther Wagner",
    "Luk\u{e1}\u{161} Tyrychtr",
    "Matthias Clasen",
    "Michael Catanzaro",
    "Nick Richards",
    "scootergrisen",
    "vanadiae",
    "Allan Day",
    "Jakub Steiner",
    "Tobias Bernard",
    "Anders Jonsson",
];
