// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Camera ports, as its about dialog says it (the desktop's
//! rulebook, R23.12): the upstream as the app's manifest declares it --
//! `crates/atomos-camera/Cargo.toml`, stated by this crate's build script
//! through the one reader of the declaration, never typed here -- and
//! upstream's copyright and authors, which no manifest holds.

use atomos_attribution::{Origin, declared};

/// The Camera's origin: its upstream, the point followed and its
/// licence as the app's manifest declares them, beside upstream's own
/// notices.
pub const ORIGIN: Origin = Origin {
    upstream: declared!(),
    // Upstream's source files' notices, as they carry them.
    copyright: "Copyright 2023 Sophie Herold\nCopyright 2023 Christopher Davis\nCopyright 2023 Lubosz Sarnecki",
    // Upstream's about dialog (`src/widgets/window.rs`), its developers
    // and then its designer, without their addresses.
    authors: &["Maximiliano Sandoval", "Jamie Murphy", "Tobias Bernard"],
};
