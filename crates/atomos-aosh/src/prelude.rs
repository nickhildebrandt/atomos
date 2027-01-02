// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/prelude.rs`; the message catalogue's look-up cut;
//! English only.
//!
//! What nearly every module of the Shell names: its wide strings and their
//! `L!` literals, and its `printf`-style formatting into them. A module of its own so that a file imports the Shell's
//! text by one line, `use crate::prelude::*;`.

pub(crate) use crate::wutil::sprintf;
pub(crate) use crate::{eprintf, printf};
pub(crate) use atomos_aosh_widestring::{IntoCharIter, L, ToWString, WExt, WString, wstr};
