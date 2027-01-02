// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/highlight/mod.rs`; its module documented and its
//! lint exception given a reason.
//!
//! Syntax highlighting of command lines (REQ-SHELL-54): the highlighter and the faces its roles
//! are drawn in, and the tests of a line's tokens for files, which read the file system and so
//! stand apart.

mod file_tester;
#[expect(
    clippy::module_inception,
    reason = "fish's layout: the highlighter is highlight.rs beside its file tester, both behind \
              this module's one path"
)]
mod highlight;

pub use highlight::*;
