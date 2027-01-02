// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The terminal's emulator: GNOME's VTE 0.80.1 translated into Rust
//! (decisions D-20261224-1333 and D-20261224-1340; the study rustterminal).
//!
//! What a program writes to its terminal is fed in as bytes; the emulator
//! decodes them as UTF-8, parses the control functions among them, and
//! carries each out on its screen as VTE does: the visible screen and the
//! alternate one, the cursor, the modes, the character sets, the tab stops,
//! the title and its stack, the terminal's properties and the hyperlinks.
//! What the terminal answers -- device attributes, status reports, colours
//! -- is queued as bytes for the program. Everything is bounded as VTE
//! bounds it, and processing takes time and memory bounded per byte.
//!
//! The emulator draws nothing and reads no device: the terminal's daemon
//! holds it beside the PTY, and its view draws what it shows -- each row
//! laid out for it as [`ringview::RingView`] says, right-to-left and mixed
//! text reordered by the one bidirectional algorithm of atomos-text.
//!
//! ```
//! use atomos_terminal_emulator::terminal::{Size, Terminal};
//!
//! let mut terminal = Terminal::new(Size::new(80, 24)?, 1000);
//! // Text, a move of the cursor, more text, and a question for its place.
//! terminal.feed(b"hello\x1b[2;3Hworld\x1b[6n");
//! assert_eq!(terminal.text(0), "hello");
//! assert_eq!(terminal.text(1), "  world");
//! // The answer goes back to the program; a title it set never does: asked
//! // for the title, the terminal answers an empty one.
//! assert_eq!(terminal.take_replies(), b"\x1b[2;8R");
//! terminal.feed(b"\x1b]2;a title\x07\x1b[21t");
//! assert_eq!(terminal.window_title(), "a title");
//! assert_eq!(terminal.take_replies(), b"\x1b]l\x1b\\");
//! # Ok::<(), atomos_terminal_emulator::terminal::SizeRefused>(())
//! ```

#![forbid(unsafe_code)]

pub mod bidi;
pub mod cell;
pub mod cluster;
pub mod colour;
pub mod modes;
pub mod parser;
pub mod ring;
pub mod ringview;
pub mod row;
pub mod shown;
mod stream;
pub mod tabstops;
pub mod terminal;
pub mod termprops;
pub mod utf8;
