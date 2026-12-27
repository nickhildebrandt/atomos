// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's clipboard history (roadmap M22.161, F4), its first
//! part: what a program copied stays to be pasted after the program has
//! closed, held in memory (D-20261224-1413-13).
//!
//! On Wayland what was copied is the copying program's, which the
//! compositor offers to be pasted and holds nothing of (R22.37): when the
//! program closes, its copy goes with it. This program reads the text of
//! each copy as it is made, through the compositor's data-control
//! protocol that its role alone is shown (decision 0303, items 6 and 7:
//! never a copy marked a secret, nothing while the session is locked),
//! and hands the compositor a source of its own that offers the same text
//! as the copy's stand-in (`atomos_clipboard_history_v1`), which the
//! compositor makes the clipboard in the step in which the copy's program
//! goes. Every other change of the clipboard -- a new copy, a clear, the
//! lock -- ends the stand-in, and the program lets the text go.
//!
//! It is a program of its own, not a part of the shell's: it draws
//! nothing, needs no toolkit, no GPU and none of the person's settings,
//! and holds the one thing the person copied, so it runs with that alone
//! -- not dumpable, its memory never swapped out, nothing written to any
//! file ([`program`]).
//!
//! - [`keeping`]: what is kept of a copy, and when, without the protocol.
//! - [`holder`]: the protocol's client and its one loop.
//! - [`program`]: the command line, the process's protection, the run.
//!
//! Its lines go to the journal through atomos-journal, as every atomos
//! program inside an image says one (§5d rule 27, decision 0256); a line
//! names what happened to a copy -- its length, why it was not kept --,
//! never its text.

#![forbid(unsafe_code)]

pub mod holder;
pub mod keeping;
pub mod program;
