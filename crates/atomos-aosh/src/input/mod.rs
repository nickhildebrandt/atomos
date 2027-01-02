// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/input/mod.rs`; the module of the terminal's
//! background colour added and the module documented.
//!
//! Input: the terminal's bytes decoded into keys and answers, queued, and matched against the
//! key bindings.

mod binding;
mod colour;
mod decode;
#[expect(
    clippy::module_inception,
    reason = "the input events and their queue are the module's own part beside decoding and \
              bindings, named as fish names it"
)]
mod input;

pub(crate) use binding::*;
pub(crate) use colour::BackgroundColour;
pub(crate) use decode::*;
pub(crate) use input::*;
