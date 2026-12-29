// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A workspace: what one tab of the Calculator holds, in one scope (the
//! owner's decisions Q5 and Q6 of 2026-12-20; the research
//! `calculator-mathematics` §7; roadmap M12.54).
//!
//! Every view of a tab works on its one workspace: a variable assigned in
//! the Scientific view is there in the Programming view, and a function
//! defined anywhere is called everywhere -- the way TI-Nspire shares a
//! problem's variables across its applications. A workspace holds:
//!
//! - its [`Scope`](scope::Scope): the variables and functions defined in it;
//! - its history: the calculations made in it ([`crate::history`]);
//! - the state of its [`View`](view::View)s: the view shown, whether the keys are
//!   shown, the angle unit of the Scientific view, the base and word size of
//!   the Programming view, and the converter's category and units.
//!
//! A workspace is written whole as a [`worksheet::Worksheet`], and the
//! program keeps the worksheets of its windows' tabs between runs in one
//! file of the same lines ([`worksheet::KeptWindow`]).
//!
//! Upstream kept the variables and functions in two files every window
//! shared, the history of the last closed window in the settings, and the
//! mode, angle unit, base, word size and units in the settings as well, so
//! that one window changed what the next one started with. Here each is the
//! workspace's. The preferences that say how a number is written -- the
//! format, the decimals, trailing zeroes, the grouping of digits -- stay the
//! application's: they are the person's, not a workspace's.

pub mod scope;
pub mod view;
pub mod worksheet;

/// The bases the Programming view offers.
pub(crate) const BASES: [u32; 4] = [2, 8, 10, 16];

/// The word sizes the Programming view offers, in bits.
pub(crate) const WORD_SIZES: [u32; 4] = [8, 16, 32, 64];
