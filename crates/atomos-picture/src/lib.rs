// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A picture a program must not trust, opened through the decode helper
//! (roadmap M22.112, the image editor research's row E1; decision 0247).
//!
//! The atomos Desktop decodes no picture in a program's own process: a
//! photo from a web page, a message or a USB stick may be made to break
//! the decoder that reads it. The decode helper, `atomos-picture-loader`,
//! decodes it in a process of its own that confines itself before it reads
//! a byte -- its limits, no new privileges, a Landlock domain without
//! paths and a seccomp allow-list made from its trace (decision 0139) --
//! and hands back pixels and metadata the program checks before it trusts
//! a number of them. This crate is the program's side; the image editor
//! research adopted glycin's split of a client and its loaders, the
//! client's checks taken from glycin's (`ATTRIBUTION.md`), its transport
//! the archive reader's kind of message rather than peer D-Bus.
//!
//! - [`protocol`]: the messages, their bounds and their readers;
//! - [`client`]: the helper started, asked for a frame at the size it is
//!   shown at, and the answer checked -- against the protocol, the
//!   request, the orientation the one metadata engine read in the helper
//!   (decisions 0233 and 0315) and its memory's seals.
//!
//! The first frame of a photo is the one the screen shows: the helper
//! decodes the picture and resizes it to the screen, so that only the
//! screen's pixels cross between the processes; the whole picture follows only when it is asked
//! for. ICC profiles are read and applied in the helper, never in the
//! program.

#![forbid(unsafe_code)]

pub mod client;
pub mod protocol;
