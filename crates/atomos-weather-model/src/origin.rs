// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Weather ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-weather/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Weather's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: UPSTREAM_COPYRIGHT,
    authors: &UPSTREAM_AUTHORS,
};

/// Upstream's copyright, as its about dialog states it
/// (`src/app/window.ts`, `showAbout`).
const UPSTREAM_COPYRIGHT: &str = "Copyright 2013-2015 The Weather Developers";

/// Upstream's developers and designers, as its about dialog lists
/// them, in its order (`src/app/window.ts`, `showAbout`), without their
/// addresses.
const UPSTREAM_AUTHORS: [&str; 9] = [
    "Giovanni Campagna",
    "Jakub Steiner",
    "Pink Sherbet Photography (D. Sharon Pruitt)",
    "Elliott Brown",
    "Analogick",
    "DBduo Photography (Daniel R. Blume)",
    "davharuk",
    "Tech Haven Ministries",
    "Jim Pennucci",
];
