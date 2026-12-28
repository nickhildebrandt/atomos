// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Sound Recorder ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-sound-recorder/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Sound Recorder's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    // Upstream's about dialog's, as it shows it: upstream hands the
    // dialog its `&` as markup, the legal section takes it as text.
    copyright: "Copyright 2013-2019 Meg Ford\nCopyright 2019-2020 Bilal Elmoussaoui & Felipe Borges\nCopyright 2024 Christopher Davis",
    // Upstream's about dialog (`src/application.ts`), its developers
    // and then its artists, without their addresses.
    authors: &[
        "Christopher Davis",
        "Meg Ford",
        "Bilal Elmoussaoui",
        "Felipe Borges",
        "Kavan Mevada",
        "Reda Lazri",
        "Garrett LeSage",
        "Hylke Bons",
        "Sam Hewitt",
    ],
};
