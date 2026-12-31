// SPDX-License-Identifier: Apache-2.0

//! The bytes a terminal sends a program, read once (CONTRIBUTING §6b, "One
//! terminal interface").
//!
//! A terminal sends a program one stream: the keys typed, in xterm's and
//! the Linux console's legacy sequences or in kitty's keyboard protocol;
//! a bracketed paste, while the program set the mode and told the decoder
//! ([`Decoder::bracketed_paste`]); the mouse's reports in xterm's SGR form; the focus
//! gained and lost; and its replies to the program's queries. They can be
//! told apart only by the one reader of the whole stream, and this crate is
//! it: `atomos-tui`'s core, once built (the brief tuicore), is to read its
//! terminal through a [`Decoder`] and through nothing else, and to write
//! each query as a [`Query`] of this crate, so that a key is never taken
//! for a reply or a reply for keys. Today `atomos-tui` reads a line and
//! asks nothing.
//!
//! A [`Decoder`] is handed each read's bytes as they came and gives whole
//! [`Event`]s: a sequence a read cut is held until it is whole, so that any
//! cut of a stream gives what the whole gives; a lone Escape, which the
//! legacy encoding cannot tell apart from the start of a sequence, waits
//! for one deadline of the caller's event loop, [`ESCAPE_DEADLINE`], and
//! where the terminal said that kitty's protocol disambiguates, the Escape
//! key is a sequence of its own and waits for nothing. What a
//! terminal sends that the decoder does not know is consumed whole and
//! reported as [`Event::Unrecognised`], never as typed text; a paste is
//! another's text and is reached only as [`atomos_terminal_text::Foreign`].
//! Nothing any program writing to the terminal can make it send -- a
//! remote host's through ssh among them -- is read as a key, in 7 bits or
//! in the 8 a program can switch the terminal to, but for REQ-CLI-294's
//! three exceptions, each of which needs a setting of the terminal or a
//! person's click: ENQ's answerback, plain text a terminal sends only
//! where a person set it; a mouse report of xterm's mode 1005 past column
//! or row 95, before the takeover's reset or after a program the person
//! runs in the background sets the mode; a title the terminal reports in 8
//! bits, where a person allowed title reports, that ends in a character of
//! UTF-8 not complete, followed by a click at column 124. A key the
//! decoder gives is the person's but for these. Whoever takes the terminal
//! over writes [`TAKEOVER_RESET`] at its start and after each program it
//! ran.
//!
//! The specifications it is written from: xterm's "`XTerm` Control
//! Sequences" (ctlseqs), the Linux console's `console_codes(4)`, and kitty's
//! "Comprehensive keyboard handling in terminals". What real terminals
//! send -- foot, kitty, xterm, VTE, tmux, an ssh hop, the Linux console and
//! a serial line -- is recorded in its tests, read by them and given to its
//! fuzz target as seeds.
//!
//! ```
//! use atomos_terminal_input::{Decoder, Event, Key, KeyCode, Modifiers, Query, Reply};
//!
//! let mut decoder = Decoder::new(1 << 20);
//! let mut events = Vec::new();
//!
//! // The program asks which of kitty's flags are on; the reply comes in
//! // the stream, between a key typed before it and one after.
//! decoder.asked(Query::KeyboardFlags);
//! decoder.decode(b"a\x1b[?1u\x1b[27u", &mut events);
//! assert_eq!(
//!     events,
//!     [
//!         Event::Key(Key::pressed(KeyCode::Character('a'), Modifiers::NONE)),
//!         Event::Reply(Reply::KeyboardFlags(1)),
//!         Event::Key(Key::pressed(KeyCode::Escape, Modifiers::NONE)),
//!     ]
//! );
//!
//! // In the legacy encoding a lone Escape waits for the deadline.
//! let mut legacy = Decoder::new(1 << 20);
//! events.clear();
//! legacy.decode(b"\x1b", &mut events);
//! assert!(legacy.awaits_deadline());
//! legacy.expire(&mut events);
//! assert_eq!(
//!     events,
//!     [Event::Key(Key::pressed(KeyCode::Escape, Modifiers::NONE))]
//! );
//! ```

#![forbid(unsafe_code)]

mod decoder;
mod event;
mod key;
mod mouse;
mod reply;
mod wiped;

pub use decoder::{Decoder, ESCAPE_DEADLINE, SEQUENCE_LIMIT, STRING_LIMIT};
pub use event::{Event, Focus, Paste};
pub use key::{Key, KeyCode, Keypad, Kind, Media, ModifierKey, Modifiers};
pub use mouse::{Action, Button, Mouse, Scroll};
pub use reply::{Colour, ModeState, Query, Reply, TAKEOVER_RESET};
