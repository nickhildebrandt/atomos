// SPDX-License-Identifier: Apache-2.0

//! What a selection's source says of what it offers, beyond its content:
//! the mark of a secret, which the programs that copy offer and the
//! compositor reads.
//!
//! It stands beside the protocols, and not in either side's crate, for the
//! reason [`role`](crate::role) does: both sides read it, and neither
//! depends on the other (the coordinator's ruling of 2026-12-27, one
//! constant written once).

/// The mime type by which a selection's source marks what it offers as a
/// secret: its presence is the mark, whatever its value (decision 0303,
/// item 7). A program offers it beside the content it copies as a secret
/// -- KDE's Klipper convention, which `KeePassXC` follows -- and the
/// compositor tells the desktop's clipboard history nothing of a selection
/// that offers it, while a window a person pastes into is offered it as
/// any other.
pub const SECRET_MARK: &str = "x-kde-passwordManagerHint";
