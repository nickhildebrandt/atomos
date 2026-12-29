// SPDX-License-Identifier: GPL-2.0-only

//! The atomos Shell's `unsafe`, and the only module of this crate that may
//! say it: CONTRIBUTING §3's exception AS (D-20261223-0659), what of fish's
//! `unsafe` no safe call of std or nix does. Each of the Shell's blocks
//! adds its own module here, and names its preconditions once, in that
//! module's documentation, under a prefix of its own, so that each
//! `SAFETY:` comment says only which it relies on and each has a test that
//! names it (C-UNSAFE-2). What stays here the coordinator decides, file by
//! file, after the Shell's blocks U1 to U4 (the coordinator's ruling 6 of
//! 2026-12-29, D-20261227-1526-33).
//!
//! - [`accounts`] (block M5, completion): the walk of the account
//!   database, which completing `~name` asks for every account's name.
//! - [`projection`] (block M4, the language): a reference into a value an
//!   [`Arc`](std::sync::Arc) owns, kept beside the `Arc` so that both live
//!   as long as each other -- a node of a parsed script held by the job
//!   that runs it.
//! - [`reader`] (block M3, the line editor): the terminal's calls.

// The one place the crate lifts the lint, and the reason §3 names this
// module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, exception AS: the atomos Shell's calls of the system and of PCRE2 that no safe call makes, and nothing beyond them.

pub(crate) mod accounts;
pub(crate) mod projection;
pub(crate) mod reader;
