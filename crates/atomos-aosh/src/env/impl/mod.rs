// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
pub(super) mod environment;
pub(super) mod var;

pub use var::{is_electric_var, is_read_only};
