// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).

//! What nearly every module of the Shell names: its wide strings and their
//! `L!` literals, and its `printf`-style formatting into them. A module of its own so that a file imports the Shell's
//! text by one line, `use crate::prelude::*;`.

pub(crate) use crate::wutil::sprintf;
pub(crate) use atomos_aosh_widestring::prelude::*;
