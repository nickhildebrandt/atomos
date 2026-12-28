// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Clocks port, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-clocks/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Clocks' origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    copyright: UPSTREAM_COPYRIGHT,
    authors: &UPSTREAM_AUTHORS,
};

/// Upstream's copyright, as its about dialog states it
/// (`src/window.vala`, `on_about_activate`), as text: the kit escapes it
/// for the about dialog, which reads it as markup.
const UPSTREAM_COPYRIGHT: &str = "\u{a9} 2011 Collabora Ltd.\n\
     \u{a9} 2012-2013 Collabora Ltd., Seif Lotfy, Emily Gonyer, Eslam Mostafa, Paolo Borelli, Volker Sobek\n\
     \u{a9} 2019-2020 Bilal Elmoussaoui & Zander Brown et al";

/// Upstream's developers, as its about dialog lists them, in its
/// order (`src/window.vala`, `on_about_activate`).
const UPSTREAM_AUTHORS: [&str; 15] = [
    "Alex Anthony",
    "Paolo Borelli",
    "Allan Day",
    "Piotr Dr\u{105}g",
    "Emily Gonyer",
    "Evgeny Bobkin",
    "Ma\u{eb}l Lavault",
    "Seif Lotfy",
    "William Jon McCann",
    "Eslam Mostafa",
    "Bastien Nocera",
    "Volker Sobek",
    "Jakub Steiner",
    "Bilal Elmoussaoui",
    "Zander Brown",
];
