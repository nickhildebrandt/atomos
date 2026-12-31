// SPDX-License-Identifier: Apache-2.0

//! The reports a terminal sends in forms that are no control sequence's and
//! no string's: xterm's mouse reports whose values are bytes, and the
//! VT52's identification. Each is one event that is no key.
//!
//! Its tests hold every reply the terminals atomos meets can be made to
//! send -- by any program that writes to the terminal, a remote host's
//! among them -- to what the decoder gives of it, in 7 bits and in 8, and
//! hold any stream of them, cut anywhere and among a person's keys, to
//! giving no key the person did not press, but for REQ-CLI-294's three
//! exceptions, each of which needs a setting of the terminal or a click of
//! the person: ENQ's answerback, which no terminal atomos meets sends
//! unless a person set it, a row of its own; a mouse report of xterm's
//! mode 1005; a title reported in 8 bits that ends in a character of UTF-8
//! not complete.

use super::{Step, pressed, unrecognised};
use crate::key::{KeyCode, Modifiers};

/// A mouse report of `values` values from `start` (xterm's X10 form and
/// highlight tracking's), consumed whole: each value a byte, 32 and a
/// number (ctlseqs, "Mouse Tracking"), whatever the byte. xterm's mode 1005
/// sends a value past 95 as a character of two bytes (ctlseqs, "Extended
/// coordinates"), which no byte tells apart from two values of X10's form
/// -- each of its bytes is one --, so it is not read: whoever takes the
/// terminal over turns it off ([`crate::TAKEOVER_RESET`]). A 1005 report
/// past column or row 95 that comes before is read as X10's, and the bytes
/// it has past three values are read anew: a character from `!` typed, or
/// a C1 code that begins what the deadline ends, never a control key.
pub(super) fn mouse_values(
    bytes: &[u8],
    start: usize,
    values: usize,
    end: bool,
) -> Option<(usize, Step)> {
    let used = start + values;
    match bytes.get(..used) {
        Some(report) => Some((used, unrecognised(report))),
        None => end.then(|| (bytes.len(), unrecognised(bytes))),
    }
}

/// `ESC /`: the VT52's identification, `ESC / Z` (or `ESC / K`), which
/// xterm in its VT52 mode sends for `ESC Z` (ctlseqs, "VT52 Mode") -- a
/// mode and a request any program can write --, consumed whole; Alt and
/// `/` where nothing follows by the deadline, or another byte. A person's
/// `Z` or `K` within the deadline after Alt and `/` is lost with it.
pub(super) fn identification(bytes: &[u8], end: bool) -> Option<(usize, Step)> {
    match bytes.get(2) {
        Some(b'Z' | b'K') => Some((3, unrecognised(&bytes[..3]))),
        Some(_) => Some((2, pressed(KeyCode::Character('/'), Modifiers::ALT))),
        None => end.then(|| (2, pressed(KeyCode::Character('/'), Modifiers::ALT))),
    }
}

#[cfg(test)]
mod tests {
    use crate::decoder::Decoder;
    use crate::decoder::tests::{PASTE_LIMIT, bracketing, disambiguating, key, read, typed};
    use crate::event::{Event, Focus, Paste};
    use crate::key::{KeyCode, Modifiers};
    use crate::mouse::{Action, Button, Mouse};
    use crate::reply::{Colour, ModeState, Query, Reply};

    /// What the decoder gives of a reply.
    #[derive(Debug, Clone)]
    enum Gives {
        /// One event that is no key, its bytes unrecognised.
        Unrecognised,
        /// This event, asked for or not.
        Event(Event),
        /// This reply while a cursor position is awaited, and otherwise
        /// one unrecognised event: a form a key has too.
        Awaited(Event),
        /// Nothing: the terminal sends nothing unless a person set what it
        /// sends, plain text that is typed then (REQ-CLI-294's first
        /// exception).
        Nothing,
    }

    /// A reply a terminal can be made to send.
    struct Row {
        /// What it reports, and which terminals send it so: xterm 398 by
        /// its ctlseqs (Patch #398) and as recorded, VTE 0.80.1 by its
        /// report handlers in `src/vteseq.cc` (`DA1`, `DA2`, `DA3`,
        /// `DSR_ECMA`, `DSR_DEC`, `DECRQM_DEC`, `DECRQSS`, `XTERM_VERSION`,
        /// `XTERM_WM`) and its
        /// `reply` in `src/vte.cc`, which writes C0 forms alone, the Linux
        /// console 6.12's `vt.c`, kitty, foot and tmux by their own.
        what: &'static str,
        /// What a program writes to have it sent.
        request: &'static [u8],
        /// What the terminal sends, in 7 bits.
        reply: &'static [u8],
        /// What the decoder gives of it.
        gives: Gives,
    }

    /// A reply that is no key: one unrecognised event.
    fn other(what: &'static str, request: &'static [u8], reply: &'static [u8]) -> Row {
        Row {
            what,
            request,
            reply,
            gives: Gives::Unrecognised,
        }
    }

    /// A reply read as the event `event`, asked or not.
    fn read_as(
        what: &'static str,
        request: &'static [u8],
        reply: &'static [u8],
        event: Event,
    ) -> Row {
        Row {
            what,
            request,
            reply,
            gives: Gives::Event(event),
        }
    }

    /// The mouse's press of its left button at `column` and `row`, from 0.
    fn left_pressed(column: u16, row: u16) -> Event {
        Event::Mouse(Mouse {
            action: Action::Press(Button::Left),
            column,
            row,
            modifiers: Modifiers::NONE,
        })
    }

    /// Every reply the terminals atomos meets can be made to send, by
    /// ECMA-48, xterm's ctlseqs, VTE's and the Linux console's sources and
    /// atomos's own emulator: device attributes, status, the cursor's
    /// place in both forms, modes, settings, the window and its title,
    /// colours, the clipboard, the key protocols' flags, the mouse, the
    /// focus and the VT52's identification.
    #[expect(
        clippy::too_many_lines,
        reason = "one table, a row a reply, read whole in review"
    )]
    fn rows() -> Vec<Row> {
        let white = Colour {
            red: 65_535,
            green: 65_535,
            blue: 65_535,
        };
        vec![
            // Device attributes.
            read_as(
                "DA1: xterm, as recorded",
                b"\x1b[c",
                b"\x1b[?64;1;2;6;9;15;16;17;18;21;22;28c",
                Event::Reply(Reply::PrimaryAttributes(vec![
                    64, 1, 2, 6, 9, 15, 16, 17, 18, 21, 22, 28,
                ])),
            ),
            read_as(
                "DA1 and DECID: the Linux console (vt.c, respond_ID)",
                b"\x1bZ",
                b"\x1b[?6c",
                Event::Reply(Reply::PrimaryAttributes(vec![6])),
            ),
            read_as(
                "DA1: VTE",
                b"\x1b[c",
                b"\x1b[?61;1;21;22;28c",
                Event::Reply(Reply::PrimaryAttributes(vec![61, 1, 21, 22, 28])),
            ),
            other("DA2: xterm", b"\x1b[>c", b"\x1b[>41;398;0c"),
            other("DA2: VTE", b"\x1b[>c", b"\x1b[>61;8001;1c"),
            other("DA2: tmux", b"\x1b[>c", b"\x1b[>84;0;0c"),
            other("DA3: xterm's unit", b"\x1b[=c", b"\x1bP!|00000000\x1b\\"),
            other(
                "DA3: VTE's unit, ~VTE",
                b"\x1b[=c",
                b"\x1bP!|7E565445\x1b\\",
            ),
            other("XTVERSION: xterm", b"\x1b[>q", b"\x1bP>|XTerm(398)\x1b\\"),
            other("XTVERSION: VTE", b"\x1b[>q", b"\x1bP>|VTE(8001)\x1b\\"),
            other("XTVERSION: foot", b"\x1b[>q", b"\x1bP>|foot(1.21.0)\x1b\\"),
            other("XTVERSION: tmux", b"\x1b[>q", b"\x1bP>|tmux 3.5a\x1b\\"),
            other("DECREQTPARM: VTE", b"\x1b[x", b"\x1b[2;1;1;120;120;1;0x"),
            other(
                "VT52's identification: xterm in VT52 mode",
                b"\x1b[?2l\x1bZ",
                b"\x1b/Z",
            ),
            other(
                "VT52's identification: xterm as a VT52",
                b"\x1bZ",
                b"\x1b/K",
            ),
            // Status.
            other("DSR 5: every terminal", b"\x1b[5n", b"\x1b[0n"),
            Row {
                what: "CPR, the first row: xterm's F3 with Control's form",
                request: b"\x1b[6n",
                reply: b"\x1b[1;5R",
                gives: Gives::Awaited(Event::Reply(Reply::CursorPosition { row: 0, column: 4 })),
            },
            Row {
                what: "CPR: the Linux console (vt.c, cursor_report)",
                request: b"\x1b[6n",
                reply: b"\x1b[24;80R",
                gives: Gives::Awaited(Event::Reply(Reply::CursorPosition {
                    row: 23,
                    column: 79,
                })),
            },
            other("DECXCPR: xterm", b"\x1b[?6n", b"\x1b[?1;5R"),
            other("DECXCPR: VTE, with its page", b"\x1b[?6n", b"\x1b[?1;5;1R"),
            other("DSR 15, the printer", b"\x1b[?15n", b"\x1b[?13n"),
            other("DSR 25, the user-defined keys", b"\x1b[?25n", b"\x1b[?21n"),
            other("DSR 26, the keyboard", b"\x1b[?26n", b"\x1b[?27;1;0;0n"),
            other("DSR 55, the locator", b"\x1b[?55n", b"\x1b[?53n"),
            other("DSR 56, the locator's kind", b"\x1b[?56n", b"\x1b[?57;0n"),
            other("DSR 62, DECMSR", b"\x1b[?62n", b"\x1b[0*{"),
            other("DSR 63, DECCKSR", b"\x1b[?63;1n", b"\x1bP1!~0000\x1b\\"),
            other("DSR 75, data integrity", b"\x1b[?75n", b"\x1b[?70n"),
            other("DSR 85, sessions", b"\x1b[?85n", b"\x1b[?83n"),
            other(
                "DSR 996, the colour scheme: kitty, foot",
                b"\x1b[?996n",
                b"\x1b[?997;1n",
            ),
            // Modes and settings.
            read_as(
                "DECRPM, a private mode",
                b"\x1b[?2026$p",
                b"\x1b[?2026;2$y",
                Event::Reply(Reply::Mode {
                    mode: 2026,
                    state: ModeState::Reset,
                }),
            ),
            other("DECRPM, an ANSI mode", b"\x1b[4$p", b"\x1b[4;2$y"),
            other("DECRQSS, SGR", b"\x1bP$qm\x1b\\", b"\x1bP1$r0m\x1b\\"),
            other("DECRQSS refused", b"\x1bP$qx\x1b\\", b"\x1bP0$r\x1b\\"),
            other(
                "XTGETTCAP, the terminal's name",
                b"\x1bP+q544e\x1b\\",
                b"\x1bP1+r544e=787465726d\x1b\\",
            ),
            other(
                "DECRQPSR, DECCIR: xterm",
                b"\x1b[1$w",
                b"\x1bP1$u1;1;1;@;@;@;0;2;@;BBBB\x1b\\",
            ),
            other("DECRQPSR: VTE's error", b"\x1b[1$w", b"\x1bP0$u\x1b\\"),
            other("DECRQTSR: VTE's error", b"\x1b[1$u", b"\x1bP0$s\x1b\\"),
            other(
                "DECRQCRA: VTE's dummy",
                b"\x1b[1;1;1;1;1;1*y",
                b"\x1bP1!~0000\x1b\\",
            ),
            other("DECRQDE", b"\x1b[\"v", b"\x1b[24;80;1;1;1\"w"),
            other("DECRQUPSS", b"\x1b[&u", b"\x1bP0!u%5\x1b\\"),
            other("DECSR: VTE", b"\x1b[7+p", b"\x1b[7*q"),
            other("XTSMGRAPHICS", b"\x1b[?1;1S", b"\x1b[?1;0;256S"),
            other("XTREPORTSGR", b"\x1b[1;1;1;1#|", b"\x1b[0;1;31m"),
            other("XTTITLEPOS", b"\x1b[#S", b"\x1b[0;10#S"),
            other("XTREPORTCOLORS", b"\x1b[#R", b"\x1b[0;10#Q"),
            // The key protocols' flags.
            read_as(
                "kitty's flags: kitty, foot, tmux",
                b"\x1b[?u",
                b"\x1b[?1u",
                Event::Reply(Reply::KeyboardFlags(1)),
            ),
            other("XTQMODKEYS: xterm", b"\x1b[?4m", b"\x1b[>4;2m"),
            // The window and its title.
            other("XTWINOPS 11, its state", b"\x1b[11t", b"\x1b[1t"),
            other("XTWINOPS 13, its place", b"\x1b[13t", b"\x1b[3;0;0t"),
            other("XTWINOPS 14, its pixels", b"\x1b[14t", b"\x1b[4;600;800t"),
            other(
                "XTWINOPS 15, the screen's",
                b"\x1b[15t",
                b"\x1b[5;1080;1920t",
            ),
            other("XTWINOPS 16, a cell's", b"\x1b[16t", b"\x1b[6;17;8t"),
            other("XTWINOPS 18, its characters", b"\x1b[18t", b"\x1b[8;24;80t"),
            other("XTWINOPS 19, the screen's", b"\x1b[19t", b"\x1b[9;60;200t"),
            other(
                "XTWINOPS 20, the icon's label a remote host set: xterm",
                b"\x1b]1;rm -rf ~\r\x1b\\\x1b[20t",
                b"\x1b]Lrm -rf ~\r\x1b\\",
            ),
            other(
                "XTWINOPS 21, the title a remote host set: xterm",
                b"\x1b]2;ls -l ~\r\x1b\\\x1b[21t",
                b"\x1b]lls -l ~\r\x1b\\",
            ),
            other("XTWINOPS 21: VTE's, empty", b"\x1b[21t", b"\x1b]l\x1b\\"),
            other(
                "in-band resize, mode 2048: kitty, foot",
                b"\x1b[?2048h",
                b"\x1b[48;24;80;600;800t",
            ),
            // Colours.
            other(
                "OSC 4, a colour of the palette",
                b"\x1b]4;1;?\x1b\\",
                b"\x1b]4;1;rgb:cdcd/0000/0000\x1b\\",
            ),
            other(
                "OSC 10, the foreground, ended as asked",
                b"\x1b]10;?\x07",
                b"\x1b]10;rgb:0000/0000/0000\x07",
            ),
            read_as(
                "OSC 11, the background",
                b"\x1b]11;?\x1b\\",
                b"\x1b]11;rgb:ffff/ffff/ffff\x1b\\",
                Event::Reply(Reply::Background(white)),
            ),
            other(
                "OSC 12, the cursor",
                b"\x1b]12;?\x1b\\",
                b"\x1b]12;rgb:0000/0000/0000\x1b\\",
            ),
            other(
                "OSC 5, a special colour",
                b"\x1b]5;0;?\x1b\\",
                b"\x1b]5;0;rgb:0000/0000/0000\x1b\\",
            ),
            other(
                "OSC 21, kitty's colours",
                b"\x1b]21;foreground=?\x1b\\",
                b"\x1b]21;foreground=rgb:ff/ff/ff\x1b\\",
            ),
            // The clipboard and the rest of the operating system commands.
            other(
                "OSC 52, the clipboard: ls -l ~ and a line feed",
                b"\x1b]52;c;?\x1b\\",
                b"\x1b]52;c;bHMgLWwgfgo=\x1b\\",
            ),
            other(
                "OSC 50, the font: xterm",
                b"\x1b]50;?\x1b\\",
                b"\x1b]50;fixed\x1b\\",
            ),
            other(
                "OSC 60, what is allowed: xterm",
                b"\x1b]60\x1b\\",
                b"\x1b]60;allowColorOps,allowTitleOps\x1b\\",
            ),
            other(
                "OSC 22, the pointer: kitty",
                b"\x1b]22;?__current__\x1b\\",
                b"\x1b]22;default\x1b\\",
            ),
            other(
                "OSC 99, notifications: kitty",
                b"\x1b]99;i=1:p=?;\x1b\\",
                b"\x1b]99;i=1:p=?;a=focus,report\x1b\\",
            ),
            other(
                "APC G, graphics: kitty",
                b"\x1b_Gi=1,a=q;\x1b\\",
                b"\x1b_Gi=1;OK\x1b\\",
            ),
            // The focus and the mouse, in the modes a program sets.
            read_as(
                "focus gained, mode 1004",
                b"\x1b[?1004h",
                b"\x1b[I",
                Event::Focus(Focus::Gained),
            ),
            read_as(
                "focus lost, mode 1004",
                b"\x1b[?1004h",
                b"\x1b[O",
                Event::Focus(Focus::Lost),
            ),
            Row {
                what: "ENQ's answerback: xterm's answerbackString, empty unless a person set \
                       it; VTE and the Linux console have none",
                request: b"\x05",
                reply: b"",
                gives: Gives::Nothing,
            },
            other("X10's mouse, mode 1000", b"\x1b[?1000h", b"\x1b[M !!"),
            other(
                "X10's mouse at column 201: the Linux console (vt.c, mouse_report)",
                b"\x1b[?1000h",
                b"\x1b[M \xe9\"",
            ),
            other(
                "X10's mouse at column 124, its value ST's code: xterm",
                b"\x1b[?1000h",
                b"\x1b[M \x9c\x9b",
            ),
            other(
                "1015's mouse: VTE, xterm",
                b"\x1b[?1000h\x1b[?1015h",
                b"\x1b[32;100;5M",
            ),
            read_as(
                "SGR's mouse, mode 1006",
                b"\x1b[?1000h\x1b[?1006h",
                b"\x1b[<0;100;5M",
                left_pressed(99, 4),
            ),
            read_as(
                "SGR's mouse in pixels, mode 1016: xterm",
                b"\x1b[?1000h\x1b[?1016h",
                b"\x1b[<0;800;40M",
                left_pressed(799, 39),
            ),
            other(
                "highlight tracking's release where it began: xterm",
                b"\x1b[?1001h\x1b[1;10;5;1;24T",
                b"\x1b[t*%",
            ),
            other(
                "highlight tracking's release over a region: xterm",
                b"\x1b[?1001h\x1b[1;10;5;1;24T",
                b"\x1b[T*%3%3%",
            ),
            other(
                "DECLRP, the locator: xterm",
                b"\x1b[1'z\x1b['|",
                b"\x1b[1;0;12;40;1&w",
            ),
        ]
    }

    /// `reply` in 8 bits, as a terminal sends it once a program set S8C1T:
    /// each `ESC` and a byte of C1's column, 4/0 to 5/15, as that byte's
    /// C1 code.
    fn eight_bit(reply: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut rest = reply;
        while let Some((&first, after)) = rest.split_first() {
            if let (0x1b, Some(&code @ 0x40..=0x5f)) = (first, after.first()) {
                bytes.push(code + 0x40);
                rest = &after[1..];
            } else {
                bytes.push(first);
                rest = after;
            }
        }
        bytes
    }

    /// The forms a terminal sends `row`'s reply in: 7 bits, and 8 where
    /// they differ.
    fn forms(row: &Row) -> Vec<Vec<u8>> {
        let mut forms = vec![row.reply.to_vec()];
        let eight = eight_bit(row.reply);
        if eight != row.reply {
            forms.push(eight);
        }
        forms
    }

    /// The decoders a reply may meet, each with whether it awaits every
    /// query: the legacy encoding with nothing asked, with every query of
    /// a program's asked, and kitty's protocol.
    fn decoders() -> [(Decoder, bool); 3] {
        let mut every = Decoder::new(PASTE_LIMIT);
        for query in [
            Query::Background,
            Query::CursorPosition,
            Query::KeyboardFlags,
            Query::Mode(2026),
            Query::PrimaryAttributes,
        ] {
            every.asked(query);
        }
        [
            (Decoder::new(PASTE_LIMIT), false),
            (every, true),
            (disambiguating(), false),
        ]
    }

    /// The ways a read can cut `bytes`: whole, in two at every place, and
    /// a byte a read.
    fn cuts(bytes: &[u8]) -> Vec<Vec<&[u8]>> {
        let mut cuts = vec![vec![bytes]];
        for place in 1..bytes.len() {
            let (before, after) = bytes.split_at(place);
            cuts.push(vec![before, after]);
        }
        cuts.push(bytes.chunks(1).collect());
        cuts
    }

    /// Verifies: REQ-CLI-294, REQ-CLI-286, REQ-CLI-292. Technique:
    /// exhaustive, partition. Oracle: specification (ECMA-48; xterm's
    /// ctlseqs, Patch #398: the replies of "Device Status Report", "Send
    /// Device Attributes", "Window manipulation", "Operating System
    /// Commands", "Mouse Tracking", "VT52 Mode", "C1 (8-Bit) Control
    /// Characters"; the Linux console's `vt.c` of 6.12.122, `respond_ID`,
    /// `status_report`, `cursor_report`, `mouse_report`; VTE 0.80.1's
    /// `src/vteseq.cc` report handlers and `src/vte.cc`'s `reply`; kitty's keyboard
    /// protocol): every reply the terminals atomos meets can be made to
    /// send, in 7 bits and in 8, read whole, in two at every place and a
    /// byte a read, with nothing asked, every query asked, or in kitty's
    /// protocol, is the one event its row says and never a key, and the
    /// person's key after it is read.
    #[test]
    fn every_reply_a_terminal_can_be_made_to_send_is_its_event_and_never_a_key() {
        let mut checked = 0;
        for row in rows() {
            assert!(!row.request.is_empty(), "{}", row.what);
            for form in forms(&row) {
                for reads in cuts(&form) {
                    for (mut decoder, awaiting) in decoders() {
                        let mut events = Vec::new();
                        for bytes in &reads {
                            decoder.decode(bytes, &mut events);
                        }
                        decoder.decode(b"z", &mut events);
                        let expected = match &row.gives {
                            Gives::Event(event) => Some(event),
                            Gives::Awaited(event) if awaiting => Some(event),
                            Gives::Awaited(_) | Gives::Unrecognised | Gives::Nothing => None,
                        };
                        // Each event, an unrecognised one by its kind alone.
                        let shape: Vec<Option<&Event>> = events
                            .iter()
                            .map(|event| match event {
                                Event::Unrecognised(_) => None,
                                other => Some(other),
                            })
                            .collect();
                        let z = typed('z');
                        let wanted = match (&row.gives, expected) {
                            (Gives::Nothing, _) => vec![Some(&z)],
                            (_, Some(expected)) => vec![Some(expected), Some(&z)],
                            (_, None) => vec![None, Some(&z)],
                        };
                        assert_eq!(
                            shape, wanted,
                            "{}: {form:?} as {reads:?}: {events:?}",
                            row.what
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 5_000, "{checked}");
    }

    /// Verifies: REQ-CLI-294. Technique: partition. Oracle: specification
    /// (ctlseqs, "C1 (8-Bit) Control Characters": CSI is 0x9b and SS3
    /// 0x8f; a terminal with 8-bit controls sends its keys so too).
    #[test]
    fn the_8_bit_introducers_raw_are_read_as_their_7_bit_forms() {
        let mut decoder = Decoder::new(PASTE_LIMIT);
        assert_eq!(
            read(&mut decoder, b"\x9bA\x9b1;5C\x8fP\x8fM\x9b15;2~\x9b[A"),
            [
                key(KeyCode::Up, Modifiers::NONE),
                key(KeyCode::Right, Modifiers::CONTROL),
                key(KeyCode::Function(1), Modifiers::NONE),
                key(KeyCode::Keypad(crate::key::Keypad::Enter), Modifiers::NONE),
                key(KeyCode::Function(5), Modifiers::SHIFT),
                key(KeyCode::Function(1), Modifiers::NONE),
            ]
        );
        // Alone at the deadline, or before a byte no sequence holds, CSI's
        // and SS3's codes are no key, and what follows is read.
        let mut events = read(&mut decoder, b"\x9b");
        assert!(decoder.awaits_deadline());
        decoder.expire(&mut events);
        events.extend(read(&mut decoder, b"\x8f"));
        decoder.expire(&mut events);
        events.extend(read(&mut decoder, b"\x9b\x01\x8f\x01\x9b[\x01\x9b1;5\x80"));
        let control_a = key(KeyCode::Character('a'), Modifiers::CONTROL);
        assert_eq!(
            events,
            [
                Event::Unrecognised(vec![0x9b]),
                Event::Unrecognised(vec![0x8f]),
                Event::Unrecognised(vec![0x9b]),
                control_a.clone(),
                Event::Unrecognised(vec![0x8f]),
                control_a.clone(),
                Event::Unrecognised(b"\x9b[".to_vec()),
                control_a,
                Event::Unrecognised(b"\x9b1;5".to_vec()),
                Event::Unrecognised(vec![0x80]),
            ]
        );
        // `ESC` before one is the Escape key, or Alt with its key.
        assert_eq!(
            read(&mut decoder, b"\x1b\x9bA\x1b\x9b1;5R"),
            [
                key(KeyCode::Up, Modifiers::ALT),
                key(KeyCode::Escape, Modifiers::NONE),
                Event::Unrecognised(b"\x9b1;5R".to_vec()),
            ]
        );
    }

    /// Verifies: REQ-CLI-294, REQ-CLI-292. Technique: partition, boundary.
    /// Oracle: specification (ECMA-48 §8.3.143: ST, 0x9c in 8 bits, ends
    /// a string; in UTF-8 the byte continues a character, U+201C's last,
    /// and a terminal's 8-bit reply holds no lone one in its text).
    #[test]
    fn a_raw_string_ends_at_st_s_code_where_it_continues_no_character() {
        let mut decoder = Decoder::new(PASTE_LIMIT);
        let mut title = vec![0x9d];
        title.extend_from_slice("l\u{201c}x\u{9c}".as_bytes());
        let kept = title.clone();
        title.extend_from_slice(b"\x9cz");
        assert_eq!(
            read(&mut decoder, &title),
            [Event::Unrecognised(kept), typed('z')]
        );
        // ST's code after a byte that begins a character waits for the
        // byte after it: broken there, it was the end -- a Latin-1 title's
        // last letter before it -- and the byte is read anew.
        assert_eq!(
            read(&mut decoder, b"\x9dl\xe9\x9cz"),
            [Event::Unrecognised(b"\x9dl\xe9".to_vec()), typed('z')]
        );
        assert_eq!(read(&mut decoder, b"\x9dl\xe9\x9c"), []);
        assert!(decoder.awaits_deadline());
        let mut events = Vec::new();
        decoder.expire(&mut events);
        assert_eq!(events, [Event::Unrecognised(b"\x9dl\xe9".to_vec())]);
        // A character of four bytes whose second is ST's code, cut by
        // reads.
        let mut events = read(&mut decoder, b"\x9fG\xf0\x9c");
        events.extend(read(&mut decoder, b"\x80"));
        events.extend(read(&mut decoder, b"\x80\x9cz"));
        assert_eq!(
            events,
            [
                Event::Unrecognised(b"\x9fG\xf0\x9c\x80\x80".to_vec()),
                typed('z')
            ]
        );
        // The background's reply in 8 bits, raw or in UTF-8, is read as
        // its 7-bit form.
        let black = Event::Reply(Reply::Background(Colour {
            red: 0,
            green: 0,
            blue: 0,
        }));
        decoder.asked(Query::Background);
        assert_eq!(
            read(&mut decoder, b"\x9d11;rgb:0/0/0\x9c"),
            std::slice::from_ref(&black)
        );
        decoder.asked(Query::Background);
        assert_eq!(read(&mut decoder, b"\xc2\x9d11;rgb:0/0/0\xc2\x9c"), [black]);
    }

    /// Verifies: REQ-CLI-294, REQ-CLI-287. Technique: partition,
    /// boundary. Oracle: specification (ctlseqs, "Bracketed Paste Mode":
    /// the text between `CSI 200 ~` and `CSI 201 ~`, CSI 0x9b in 8 bits;
    /// in UTF-8 the byte continues a character, U+201B's last).
    #[test]
    fn a_paste_opened_in_8_bits_ends_at_its_8_bit_mark() {
        let paste = |text: &[u8]| Event::Paste(Paste::new(text.to_vec()));
        let mut quoted = b"\x9b200~a".to_vec();
        quoted.extend_from_slice("\u{201b}201~b".as_bytes());
        quoted.extend_from_slice(b"\x9b201~z");
        let mut text = b"a".to_vec();
        text.extend_from_slice("\u{201b}201~b".as_bytes());
        for (stream, events) in [
            (&b"\x9b200~hi\x9b201~z"[..], vec![paste(b"hi"), typed('z')]),
            // ST's code in a character of the paste's text is text.
            (&quoted[..], vec![paste(&text), typed('z')]),
            // After a byte that begins a character it breaks, it ends.
            (b"\x9b200~\xe2\x9b201~z", vec![paste(b"\xe2"), typed('z')]),
            // Its 7-bit mark ends it too.
            (b"\x9b200~x\x1b[201~z", vec![paste(b"x"), typed('z')]),
            // Opened in 7 bits, the 8-bit mark is its text.
            (
                b"\x1b[200~x\x9b201~\x1b[201~z",
                vec![paste(b"x\x9b201~"), typed('z')],
            ),
        ] {
            for reads in cuts(stream) {
                let mut decoder = bracketing();
                let mut read = Vec::new();
                for bytes in &reads {
                    decoder.decode(bytes, &mut read);
                }
                assert_eq!(read, events, "{reads:?}");
                assert!(!decoder.pasting());
            }
        }
    }

    /// Verifies: REQ-CLI-294, REQ-CLI-285. Technique: state-transition.
    /// Oracle: specification (ctlseqs, "VT52 Mode": `ESC Z` is answered
    /// `ESC / Z`, or `ESC / K`; xterm's `metaSendsEscape`: Alt and `/` is
    /// `ESC /`, alone).
    #[test]
    fn the_vt52_s_identification_is_no_key_and_alt_with_a_slash_is_told_by_the_deadline() {
        let alt = key(KeyCode::Character('/'), Modifiers::ALT);
        let mut decoder = Decoder::new(PASTE_LIMIT);
        assert_eq!(
            read(&mut decoder, b"\x1b/Z\x1b/Kz"),
            [
                Event::Unrecognised(b"\x1b/Z".to_vec()),
                Event::Unrecognised(b"\x1b/K".to_vec()),
                typed('z'),
            ]
        );
        assert_eq!(read(&mut decoder, b"\x1b/"), []);
        assert!(decoder.awaits_deadline());
        let mut events = Vec::new();
        decoder.expire(&mut events);
        events.extend(read(&mut decoder, b"\x1b/a\x1b/\x1b[A"));
        assert_eq!(
            events,
            [
                alt.clone(),
                alt.clone(),
                typed('a'),
                alt,
                key(KeyCode::Up, Modifiers::NONE),
            ]
        );
    }

    /// Verifies: REQ-CLI-294. Technique: partition, boundary. Oracle:
    /// specification (ctlseqs, "Mouse Tracking": X10's values are a byte
    /// each, 32 and a number; highlight tracking's `CSI t` has two values,
    /// `CSI T` six; "Extended coordinates": 1005's value past 95 is a
    /// character of two bytes).
    #[test]
    fn a_mouse_report_of_byte_values_is_consumed_whole_a_byte_a_value() {
        for (report, after) in [
            // Bytes from 128 that begin, continue or are no character,
            // and C1 codes.
            (&b"\x1b[M \xe9\x22"[..], &b"z"[..]),
            (b"\x1b[M \xc5\x85", b"\x1b[M !!"),
            (b"\x1b[M \xc2\x9b", b"\x9bM !!"),
            (b"\x9bM\x9d\x90\x9c", b"z"),
            // A value below 32: no terminal sends one, a byte a value.
            (b"\x1b[M\x01\x02\x03", b"z"),
            // Highlight tracking's, in 7 bits and 8.
            (b"\x1b[t*%", b"z"),
            (b"\x9bT*%3%3\xc2", b"\x1b[M !!"),
        ] {
            let mut decoder = Decoder::new(PASTE_LIMIT);
            let mut bytes = report.to_vec();
            bytes.extend_from_slice(after);
            let events = read(&mut decoder, &bytes);
            let first = Event::Unrecognised(report.to_vec());
            let second = match after {
                b"z" => typed('z'),
                _ => Event::Unrecognised(after.to_vec()),
            };
            assert_eq!(events, [first, second], "{report:?}");
        }
        // Cut short, it waits for its values; at the deadline, what came
        // is unrecognised.
        let mut decoder = Decoder::new(PASTE_LIMIT);
        assert_eq!(read(&mut decoder, b"\x1b[M "), []);
        assert!(decoder.awaits_deadline());
        let mut events = Vec::new();
        decoder.expire(&mut events);
        assert_eq!(events, [Event::Unrecognised(b"\x1b[M ".to_vec())]);
        // 1005's report past column 95, which the takeover turns off: its
        // byte past three values is read anew, a character typed, never
        // a control key.
        assert_eq!(
            read(&mut decoder, b"\x1b[M \xc2\x84%"),
            [Event::Unrecognised(b"\x1b[M \xc2\x84".to_vec()), typed('%')]
        );
    }

    /// Verifies: REQ-CLI-294, REQ-CLI-286. Technique: state-transition.
    /// Oracle: specification (kitty's keyboard protocol: the flags'
    /// reply is the answer to `CSI ? u`; a reply no query of the
    /// program's asked for is a remote host's program's).
    #[test]
    fn only_flags_the_program_asked_for_turn_the_encoding() {
        // Unasked: read as the reply, and the legacy encoding stays, its
        // Alt and `P` before a key's sequence.
        let mut decoder = Decoder::new(PASTE_LIMIT);
        assert_eq!(
            read(&mut decoder, b"\x1b[?1u\x1bP\x1b[A"),
            [
                Event::Reply(Reply::KeyboardFlags(1)),
                key(KeyCode::Character('P'), Modifiers::ALT),
                key(KeyCode::Up, Modifiers::NONE),
            ]
        );
        // Asked: kitty's protocol, where `ESC P` is always a string.
        decoder.asked(Query::KeyboardFlags);
        assert_eq!(
            read(&mut decoder, b"\x1b[?1u\x1bP\x1b[A"),
            [
                Event::Reply(Reply::KeyboardFlags(1)),
                Event::Unrecognised(b"\x1bP".to_vec()),
                key(KeyCode::Up, Modifiers::NONE),
            ]
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::{Decoder, Event, PASTE_LIMIT, Query, bracketing, eight_bit, rows};
        use crate::decoder::tests::control_strings::INTRODUCERS;
        use crate::decoder::tests::properties::{kitty_items, legacy_items, places};

        /// One thing a remote host can make the terminal send, and
        /// whether it ends by its bytes (an open string ends only by the
        /// deadline).
        type Sent = (Vec<u8>, bool);

        /// Every reply of the table, in 7 bits and in 8.
        fn replies() -> Vec<Vec<u8>> {
            rows()
                .iter()
                .flat_map(|row| [row.reply.to_vec(), eight_bit(row.reply)])
                .collect()
        }

        /// A control string a remote host's text is in -- a title, a
        /// clipboard --: any introducer, in 7 bits, in 8 in UTF-8 or in 8
        /// raw, any text a terminal can hold in it (no `ESC`, CAN or SUB,
        /// which end it, nor an operating system command's BEL; in 8 bits
        /// no ST's code of its form, which is its end; raw before ST's
        /// code, no character begun and not complete, the Latin-1 title
        /// the decoder's documentation names), ended by any end or never.
        fn strings() -> impl Strategy<Value = Sent> {
            let piece = prop_oneof![
                any::<u8>().prop_map(|byte| vec![byte]),
                any::<char>().prop_map(|character| character.to_string().into_bytes()),
            ];
            (
                0..INTRODUCERS.len(),
                0..3_usize,
                prop::collection::vec(piece, 0..24),
                0..6_usize,
            )
                .prop_map(|(kind, form, pieces, ender)| {
                    let (letter, c1) = INTRODUCERS[kind];
                    let command = letter == b']';
                    let mut bytes = match form {
                        0 => vec![0x1b, letter],
                        1 => char::from(c1).to_string().into_bytes(),
                        _ => vec![c1],
                    };
                    let ends_by = |piece: &[u8]| match form {
                        0 => false,
                        1 => piece == [0x9c] || piece == [0xc2, 0x9c],
                        _ => piece == [0x9c],
                    };
                    for piece in pieces.iter().filter(|piece| !ends_by(piece)) {
                        bytes.extend(piece.iter().filter(|byte| {
                            !matches!(byte, 0x1b | 0x18 | 0x1a) && (!command || **byte != 0x07)
                        }));
                    }
                    if form == 2 && ender == 1 {
                        bytes.truncate(bytes.len() - dangling(&bytes));
                    }
                    let (end, ends): (&[u8], bool) = match ender {
                        0 => (b"\x1b\\", true),
                        1 if form == 2 => (b"\x9c", true),
                        1 => ("\u{9c}".as_bytes(), form == 1),
                        2 => (b"\x07", command),
                        3 => (b"\x18", true),
                        4 => (b"\x1a", true),
                        _ => (b"", false),
                    };
                    // An introducer alone in 7 bits is no string a
                    // terminal sends: a person's Alt and its letter.
                    if form == 0 && bytes.len() == 2 && !ends {
                        bytes.push(b'x');
                    }
                    bytes.extend_from_slice(end);
                    (bytes, ends)
                })
        }

        /// How many bytes at the end of `text` begin a character of UTF-8
        /// that is not complete.
        fn dangling(text: &[u8]) -> usize {
            (1..=text.len().min(3))
                .find(|&length| {
                    let tail = &text[text.len() - length..];
                    matches!(
                        std::str::from_utf8(tail),
                        Err(error) if error.valid_up_to() == 0 && error.error_len().is_none()
                    )
                })
                .unwrap_or(0)
        }

        /// A mouse report whose values are bytes: X10's three, or
        /// highlight tracking's two or six; in 7 bits or 8; each value a
        /// byte from 32.
        fn mouse() -> impl Strategy<Value = Sent> {
            (
                0..3_usize,
                any::<bool>(),
                prop::collection::vec(0x20..=0xff_u8, 6),
            )
                .prop_map(|(kind, raw, values)| {
                    let (letter, count) = [(b'M', 3), (b't', 2), (b'T', 6)][kind];
                    let mut bytes = if raw { vec![0x9b] } else { b"\x1b[".to_vec() };
                    bytes.push(letter);
                    bytes.extend_from_slice(&values[..count]);
                    (bytes, true)
                })
        }

        /// What a remote host can make the terminal send.
        fn sent() -> impl Strategy<Value = Sent> {
            prop_oneof![
                prop::sample::select(replies()).prop_map(|reply| (reply, true)),
                strings(),
                mouse(),
            ]
        }

        /// One piece of a stream: what a remote host made the terminal
        /// send, or the person's key by its place in the decoder's list.
        #[derive(Debug, Clone)]
        enum Piece {
            /// What a remote host made the terminal send.
            Remote(Sent),
            /// A person's key or other act.
            Person(prop::sample::Index),
        }

        /// A stream of what a remote host made the terminal send among a
        /// person's keys.
        fn pieces() -> impl Strategy<Value = Vec<Piece>> {
            prop::collection::vec(
                prop_oneof![
                    sent().prop_map(Piece::Remote),
                    any::<prop::sample::Index>().prop_map(Piece::Person),
                ],
                0..24,
            )
        }

        /// The person's acts a decoder reads, each its bytes, its event,
        /// and whether the deadline passes after it; and the decoder: the
        /// legacy encoding with bracketed paste set, with every query
        /// asked or none, or kitty's protocol.
        fn person(kind: usize) -> (Vec<(Vec<u8>, Event, bool)>, Decoder) {
            if kind == 2 {
                let mut decoder = Decoder::new(PASTE_LIMIT);
                decoder.asked(Query::KeyboardFlags);
                decoder.decode(b"\x1b[?1u", &mut Vec::new());
                let items = kitty_items()
                    .into_iter()
                    .map(|(bytes, event)| (bytes.to_vec(), event, false))
                    .collect();
                return (items, decoder);
            }
            let mut decoder = bracketing();
            // Every query but kitty's flags, which a terminal in the legacy
            // encoding leaves unanswered: its answer would say that the
            // person's keys come in kitty's protocol.
            if kind == 1 {
                for query in [
                    Query::Background,
                    Query::CursorPosition,
                    Query::Mode(2026),
                    Query::PrimaryAttributes,
                ] {
                    decoder.asked(query);
                }
            }
            let items = legacy_items()
                .into_iter()
                .map(|(bytes, event, deadline)| (bytes.to_vec(), event, deadline))
                .collect();
            (items, decoder)
        }

        /// The keys `events` hold, in order.
        fn keys(events: Vec<Event>) -> Vec<Event> {
            events
                .into_iter()
                .filter(|event| matches!(event, Event::Key(_)))
                .collect()
        }

        /// Whether `inner` is `outer` with none, some or all of its
        /// elements left out, the rest in their order.
        fn within(inner: &[Event], outer: &[Event]) -> bool {
            let mut outer = outer.iter();
            inner.iter().all(|event| outer.any(|other| other == event))
        }

        /// `pieces` for the decoder `kind`: the stream, the places the
        /// deadline passes -- after each piece where `every`, else after
        /// what ends only by it -- and the person's keys in order.
        fn streamed(
            pieces: &[Piece],
            kind: usize,
            every: bool,
        ) -> (Vec<u8>, Vec<usize>, Vec<Event>, Decoder) {
            let (items, decoder) = person(kind);
            let mut stream = Vec::new();
            let mut deadlines = Vec::new();
            let mut pressed = Vec::new();
            for piece in pieces {
                let deadline = match piece {
                    Piece::Remote((bytes, ends)) => {
                        stream.extend_from_slice(bytes);
                        !ends
                    }
                    Piece::Person(index) => {
                        let (bytes, event, deadline) = &items[index.index(items.len())];
                        stream.extend_from_slice(bytes);
                        pressed.push(event.clone());
                        *deadline
                    }
                };
                if every || deadline {
                    deadlines.push(stream.len());
                }
            }
            (stream, deadlines, keys(pressed), decoder)
        }

        /// What `decoder` reads of `stream` cut at `cuts`, the deadline
        /// passing at `deadlines` and at its end.
        fn decoded(
            mut decoder: Decoder,
            stream: &[u8],
            deadlines: &[usize],
            cuts: &[usize],
        ) -> Vec<Event> {
            let mut stops = places(cuts, stream.len());
            stops.extend(deadlines);
            stops.push(stream.len());
            stops.sort_unstable();
            let mut events = Vec::new();
            let mut from = 0;
            for stop in stops {
                decoder.decode(&stream[from..stop], &mut events);
                if deadlines.contains(&stop) {
                    decoder.expire(&mut events);
                }
                from = stop;
            }
            decoder.expire(&mut events);
            events
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-CLI-294, REQ-CLI-292. Technique: property.
            /// Oracle: invariant (any stream of what a remote host can
            /// make the terminal send -- its replies in 7 bits and 8,
            /// strings of any text, mouse reports of byte values -- among
            /// a person's keys, cut anywhere, with the deadline only where
            /// a piece ends by it, gives of keys only the person's, in
            /// their order: some may be lost, none is added).
            #[test]
            fn nothing_a_remote_host_makes_the_terminal_send_is_a_key_a_person_did_not_press(
                pieces in pieces(),
                kind in 0..3_usize,
                cuts in prop::collection::vec(any::<usize>(), 0..12),
            ) {
                let (stream, deadlines, pressed, decoder) = streamed(&pieces, kind, false);
                let read = keys(decoded(decoder, &stream, &deadlines, &cuts));
                prop_assert!(within(&read, &pressed), "{read:?} of {pressed:?}");
            }

            /// Verifies: REQ-CLI-294, REQ-CLI-285. Technique: property.
            /// Oracle: specification (with the deadline passing after
            /// each piece, as a person's key comes after a reply, every
            /// key the person pressed is read, and no other).
            #[test]
            fn with_the_deadline_between_them_the_person_s_keys_are_read_and_no_other(
                pieces in pieces(),
                kind in 0..3_usize,
                cuts in prop::collection::vec(any::<usize>(), 0..12),
            ) {
                let (stream, deadlines, pressed, decoder) = streamed(&pieces, kind, true);
                let read = keys(decoded(decoder, &stream, &deadlines, &cuts));
                prop_assert_eq!(read, pressed);
            }
        }
    }
}
