// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/input/decode.rs`; its sequence readers split by
//! kind, the background colour read by atomos's own module and its tests named
//! by what they show.
//!
//! Decoding what the terminal sends: UTF-8 text, and the control sequences of keys (CSI, SS3,
//! the kitty keyboard protocol and legacy forms, ECMA-48 and doc_src/terminal-compatibility.rst)
//! and of the terminal's answers (OSC 11, DCS for XTVERSION and XTGETTCAP).

use std::time::Duration;

use atomos_aosh_widestring::{
    WString, bytes2wcstring, encode_byte_to_char, fish_reserved_codepoint,
};

use super::{
    binding::{self, match_key_event_to_key},
    colour,
    input::{
        CharEvent, ImplicitEvent, InputEventQueuer, InputEventTrigger, KeyEvent, QueryResponse,
        QueryResultEvent, is_event_blocked_when_querying, next_input_event, stop_query,
    },
};
use crate::{
    common::shell_modes,
    fd_readable_set::Timeout,
    flog::{FloggableDisplay, flog},
    key::{
        self, Key, Modifiers, ViewportPosition, alt, canonicalize_control_char,
        canonicalize_keyed_control_char, char_to_symbol, function_key, shift,
    },
    tty_handoff::{
        SCROLL_CONTENT_UP_TERMINFO_CODE, TERMINAL_OS_NAME, XTGETTCAP_QUERY_OS_NAME, XTVERSION,
        maybe_set_kitty_keyboard_capability, maybe_set_scroll_content_up_capability,
    },
};

/// How long the next byte of a control sequence is waited for where the terminal is trusted
/// (omit-term-workarounds).
pub(crate) const LONG_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The most parameters a CSI sequence has: NPAR, nominally 16.
const CSI_PARAMETERS: usize = 16;

/// A CSI sequence's parameters, each with up to three sub-parameters.
type Parameters = [[u32; 4]; CSI_PARAMETERS];

/// How far an escape sequence was read.
#[derive(Debug)]
enum EscapeSequenceParseState {
    /// No sequence: the bytes are read as text.
    Incomplete,
    /// The sequence's event, if it has one.
    Complete(CharEvent),
    /// The sequence was refused, or has no event.
    Error,
}

/// An escape sequence read: its state, and how many escapes before it were not consumed.
#[derive(Debug)]
pub(crate) struct EscapeSequenceParseResult {
    /// How far the sequence was read.
    state: EscapeSequenceParseState,
    /// The escapes before the sequence, read as alt or as the escape key.
    unconsumed_escapes: u8,
}

/// What a code of the kitty keyboard protocol's private use area is.
#[derive(Debug, PartialEq)]
enum KittyCode {
    /// A key of the Shell's.
    Key(char),
    /// A key with no event: a lock, a modifier, a media key.
    Silent,
    /// No functional key: the code is the key's code point.
    Other,
}

/// Decodes `read_byte` and what follows it into events on `queuer`.
pub(super) fn on_byte_read<Queuer: InputEventQueuer + ?Sized>(queuer: &mut Queuer, read_byte: u8) {
    queuer.on_byte_read(read_byte);
}

impl<T: InputEventQueuer + ?Sized> InputEventQueuerExt for T {}

/// What every input event queue does with the bytes it reads and the keys it matches.
pub(crate) trait InputEventQueuerExt: InputEventQueuer {
    /// Read a key from our fd, the bindings applied.
    fn read_char(&mut self) -> CharEvent {
        binding::read_char(self)
    }

    /// The next argument of the input function, last pushed first.
    fn function_pop_arg(&mut self) -> Option<char> {
        self.get_input_data_mut().input_function_args.pop()
    }

    /// Decodes `read_byte`, with the bytes a sequence or a code point needs after it, into the
    /// event it is, queued.
    fn on_byte_read(&mut self, read_byte: u8) {
        let mut buffer = vec![read_byte];
        let escape_sequence = if read_byte == b'\x1b' {
            self.parse_escape_sequence(&mut buffer, false)
        } else {
            if self.paste_is_buffering() {
                self.paste_push_char(read_byte);
                return;
            }
            EscapeSequenceParseResult {
                state: EscapeSequenceParseState::Incomplete,
                unconsumed_escapes: 0,
            }
        };
        let (in_fd, ioport_fd, notifier) =
            (self.get_in_fd(), self.get_ioport_fd(), self.notifier());
        let decoded = decode_utf8_at_least_one(&mut buffer, |buffer| {
            buffer.push(
                match next_input_event(in_fd, ioport_fd, Timeout::Forever, notifier) {
                    InputEventTrigger::Byte(byte) => byte,
                    _ => 0,
                },
            );
        });
        let mut event = match (decoded, escape_sequence.state) {
            (Err(refusal), _) => {
                self.enqueue_event(refusal);
                None
            }
            (Ok(_), EscapeSequenceParseState::Error) => None,
            (Ok(_), EscapeSequenceParseState::Complete(event)) => Some(event),
            (Ok(decoded), EscapeSequenceParseState::Incomplete) => text_event(&buffer, decoded),
        };
        if escape_sequence.unconsumed_escapes != 0 {
            let escapes = escape_sequence.unconsumed_escapes;
            let escape_left = event.as_mut().is_none_or(|event| {
                event.get_key_mut().is_none_or(|key_event| {
                    let have_legacy_escape =
                        if !key_event.key.modifiers.alt && !key_event.key.explicit_modifiers {
                            key_event.key.modifiers.alt = true;
                            escapes == 2
                        } else {
                            assert_eq!(escapes, 1, "an alt key consumes one escape at the most");
                            true
                        };
                    if have_legacy_escape {
                        key_event.seq.remove(0);
                    }
                    have_legacy_escape
                })
            });
            if escape_left {
                self.enqueue_event(CharEvent::from_key_seq(
                    KeyEvent::from_raw(key::ESCAPE),
                    WString::from_str("\x1b"),
                ));
            }
        }
        if let Some(event) = event {
            self.enqueue_event(event);
        }
    }

    /// Queues `event` in front, or behind while a query waits; the interrupt key ends the query.
    fn enqueue_event(&mut self, event: CharEvent) {
        let vintr = shell_modes().control_chars[libc::VINTR];
        self.enqueue_event_interrupted_by(event, vintr);
    }

    /// Queues `event` in front, or behind while a query waits; the key of `vintr` (if not zero)
    /// ends the query.
    fn enqueue_event_interrupted_by(&mut self, event: CharEvent, vintr: u8) {
        if !self.is_blocked_querying() || !is_event_blocked_when_querying(&event) {
            self.push_front(event);
            return;
        }
        if vintr != 0
            && event.get_key().is_some_and(|key_event| {
                match_key_event_to_key(&key_event.key, &Key::from_single_byte(vintr)).is_some()
            })
        {
            flog!(
                reader,
                "Received interrupt key, giving up waiting for response from terminal"
            );
            let stopped = stop_query(self.blocking_query_mut());
            assert!(stopped, "a query was waited for");
            self.get_input_data_mut().queue.clear();
            self.push_front(CharEvent::QueryResult(QueryResultEvent::Interrupted));
            flog!(
                reader,
                "Still blocked on response from terminal, deferring key event",
                event
            );
            return;
        }
        self.push_back(event);
    }

    /// Reads the escape sequence that `buffer`'s escape begins.
    fn parse_escape_sequence(
        &mut self,
        buffer: &mut Vec<u8>,
        recursive: bool,
    ) -> EscapeSequenceParseResult {
        use EscapeSequenceParseState::{Complete, Error, Incomplete};
        assert_eq!(
            buffer.as_slice(),
            b"\x1b",
            "a sequence begins with its escape"
        );
        let parsed_sequence = if let Some(next) = self.read_sequence_byte(buffer) {
            match next {
                b'\x1b' if !recursive => {
                    buffer.pop();
                    let mut inner = self.parse_escape_sequence(buffer, true);
                    match &mut inner.state {
                        Incomplete => buffer.insert(0, b'\x1b'),
                        Complete(CharEvent::Key(key_event)) => key_event.seq.insert(0, '\x1b'),
                        _ => (),
                    }
                    inner.unconsumed_escapes += 1;
                    return inner;
                }
                b'[' => self.parse_csi(buffer),
                b'O' => self.parse_ss3(buffer),
                b']' => self.parse_osc(buffer),
                b'P' => self.parse_dcs(buffer),
                _ => {
                    return EscapeSequenceParseResult {
                        state: Incomplete,
                        unconsumed_escapes: 1,
                    };
                }
            }
        } else {
            Some(char_event(buffer, KeyEvent::from_raw(key::ESCAPE)))
        };
        EscapeSequenceParseResult {
            state: parsed_sequence.map_or(Error, Complete),
            unconsumed_escapes: 0,
        }
    }

    /// The next byte of a sequence, 0xff where none comes.
    fn next_sequence_byte(&mut self, buffer: &mut Vec<u8>) -> u8 {
        self.read_sequence_byte(buffer).unwrap_or(0xff)
    }

    /// Reads a CSI sequence: its parameters, then its final byte's event.
    fn parse_csi(&mut self, buffer: &mut Vec<u8>) -> Option<CharEvent> {
        let Some(mut byte) = self.read_sequence_byte(buffer) else {
            return Some(char_event(buffer, KeyEvent::from(alt('['))));
        };
        let private_mode = match byte {
            b'[' => {
                // Illegal CSI command: the Linux console's F1 to F5.
                let number = match self.next_sequence_byte(buffer) {
                    final_byte @ b'A'..=b'E' => final_byte - b'A' + 1,
                    _ => return invalid_sequence(buffer),
                };
                return Some(char_event(
                    buffer,
                    KeyEvent::new(Modifiers::default(), function_key(number)),
                ));
            }
            b'?' | b'<' | b'=' | b'>' => {
                let mode = Some(byte);
                byte = self.next_sequence_byte(buffer);
                mode
            }
            _ => None,
        };
        let mut params: Parameters = [[0; 4]; CSI_PARAMETERS];
        let mut count = 0;
        let mut subcount = 0;
        while count < CSI_PARAMETERS && (0x30..=0x3f).contains(&byte) {
            if byte.is_ascii_digit() {
                // A parameter beyond u32 is refused.
                let Some(value) = params[count][subcount]
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(u32::from(byte - b'0')))
                else {
                    return invalid_sequence(buffer);
                };
                params[count][subcount] = value;
            } else if byte == b':' && subcount < 3 {
                subcount += 1;
            } else if byte == b';' {
                count += 1;
                subcount = 0;
            } else {
                // Unexpected character or unrecognized CSI
                return invalid_sequence(buffer);
            }
            byte = self.next_sequence_byte(buffer);
        }
        if byte != b'$' && !(0x40..=0x7e).contains(&byte) {
            return invalid_sequence(buffer);
        }
        self.csi_event(buffer, private_mode, byte, &params)
    }

    /// The event of a CSI sequence ending in `final_byte`.
    fn csi_event(
        &mut self,
        buffer: &mut Vec<u8>,
        private_mode: Option<u8>,
        final_byte: u8,
        params: &Parameters,
    ) -> Option<CharEvent> {
        let masked_key = |key: char| kitty_key(params, key, None, None);
        let key = match final_byte {
            b'$' => {
                if self.next_sequence_byte(buffer) == b'y' {
                    // DECRPM/DECRQM
                    return None;
                }
                match params[0][0] {
                    // rxvt style
                    23 => KeyEvent::from(shift(function_key(11))),
                    24 => KeyEvent::from(shift(function_key(12))),
                    _ => return None,
                }
            }
            b'A' => masked_key(key::UP),
            b'B' => masked_key(key::DOWN),
            b'C' => masked_key(key::RIGHT),
            b'D' => masked_key(key::LEFT),
            b'E' => masked_key('5'),       // Numeric keypad
            b'F' => masked_key(key::END),  // PC/xterm style
            b'H' => masked_key(key::HOME), // PC/xterm style
            b'M' | b'm' => return self.csi_mouse(buffer, private_mode, final_byte, params),
            b't' => {
                flog!(reader, "mouse event");
                // VT200 button released in mouse highlighting mode at valid text location. 5 chars.
                self.skip_sequence_bytes(buffer, 2);
                return None;
            }
            b'T' => {
                flog!(reader, "mouse event");
                // VT200 button released in mouse highlighting mode past end-of-line. 9 characters.
                self.skip_sequence_bytes(buffer, 6);
                return None;
            }
            b'P' => masked_key(function_key(1)),
            b'Q' => masked_key(function_key(2)),
            b'R' => return cursor_position(buffer, params),
            b'S' => masked_key(function_key(4)),
            b'~' => self.csi_tilde_key(buffer, params)?,
            b'c' if private_mode == Some(b'?') => {
                flog!(reader, "Received Primary Device Attribute response");
                return Some(query_response(QueryResponse::PrimaryDeviceAttribute));
            }
            b'n' if private_mode == Some(b'?') && params[0] == [997, 0, 0, 0] => {
                if !matches!(params[1], [1 | 2, 0, 0, 0]) {
                    return None;
                }
                flog!(reader, "Received color theme change");
                return Some(CharEvent::Implicit(ImplicitEvent::NewColourTheme));
            }
            b'u' if private_mode == Some(b'?') => {
                maybe_set_kitty_keyboard_capability();
                return None;
            }
            b'u' => kitty_csi_u_key(buffer, params)?,
            b'Z' => KeyEvent::from(shift(key::TAB)),
            b'I' => return Some(CharEvent::Implicit(ImplicitEvent::FocusIn)),
            b'O' => return Some(CharEvent::Implicit(ImplicitEvent::FocusOut)),
            _ => return None,
        };
        Some(char_event(buffer, key))
    }

    /// Reads and drops `count` bytes of a sequence.
    fn skip_sequence_bytes(&mut self, buffer: &mut Vec<u8>, count: usize) {
        for _ in 0..count {
            self.next_sequence_byte(buffer);
        }
    }

    /// The event of a mouse report: X10 or modified VT200 (`M`), or extended SGR/1006 (`<`,
    /// `M` for a press, `m` for a release). Only a plain left click is an event.
    fn csi_mouse(
        &mut self,
        buffer: &mut Vec<u8>,
        private_mode: Option<u8>,
        final_byte: u8,
        params: &Parameters,
    ) -> Option<CharEvent> {
        flog!(reader, "mouse event");
        let sgr = private_mode == Some(b'<');
        if !sgr && final_byte == b'm' {
            return None;
        }
        let Some(button) = self.mouse_value(buffer, sgr, params[0][0]) else {
            return invalid_sequence(buffer);
        };
        let Some(x) = self
            .mouse_value(buffer, sgr, params[1][0])
            .and_then(from_one)
        else {
            return invalid_sequence(buffer);
        };
        let Some(y) = self
            .mouse_value(buffer, sgr, params[2][0])
            .and_then(from_one)
        else {
            return invalid_sequence(buffer);
        };
        let (modifiers, _caps_lock) = parse_mask((button >> 2) & 0x07);
        let code = button & 0x43;
        if code != 0 || final_byte != b'M' || modifiers.is_some() {
            return None;
        }
        Some(CharEvent::Implicit(ImplicitEvent::MouseLeft(
            ViewportPosition { x, y },
        )))
    }

    /// A value of a mouse report: SGR's parameter, or X10's next byte, 32 above its value.
    fn mouse_value(&mut self, buffer: &mut Vec<u8>, sgr: bool, param: u32) -> Option<u32> {
        if sgr {
            return Some(param);
        }
        u32::from(self.next_sequence_byte(buffer)).checked_sub(32)
    }

    /// The key of a CSI sequence ending in `~`, by its first parameter; none for a sequence
    /// without a key (a paste's start and end among them).
    fn csi_tilde_key(&mut self, buffer: &[u8], params: &Parameters) -> Option<KeyEvent> {
        let masked_key = |key: char| kitty_key(params, key, None, None);
        let number = params[0][0];
        // The function key `first` plus how far `number` is above `from`.
        let nth = |first: u8, from: u32| {
            function_key(first + u8::try_from(number - from).unwrap_or_default())
        };
        Some(match number {
            1 | 7 => masked_key(key::HOME), // VT220/tmux style, rxvt style
            2 => masked_key(key::INSERT),
            3 => masked_key(key::DELETE),
            4 | 8 => masked_key(key::END), // VT220/tmux style, rxvt style
            5 => masked_key(key::PAGE_UP),
            6 => masked_key(key::PAGE_DOWN),
            11..=15 => masked_key(nth(1, 11)),
            17..=21 => masked_key(nth(6, 17)),
            23 | 24 => masked_key(nth(11, 23)),
            // rxvt style
            25 | 26 => KeyEvent::from(shift(nth(3, 25))),
            28 | 29 => KeyEvent::from(shift(nth(5, 28))),
            31 | 32 => KeyEvent::from(shift(nth(7, 31))),
            33 | 34 => KeyEvent::from(shift(nth(9, 33))),
            27 => {
                let Some(key) = char::from_u32(params[2][0]) else {
                    invalid_sequence(buffer);
                    return None;
                };
                masked_key(canonicalize_keyed_control_char(key))
            }
            200 => {
                self.paste_start_buffering();
                return None;
            }
            201 => {
                self.paste_commit();
                return None;
            }
            _ => return None,
        })
    }

    /// Reads an SS3 sequence: a key, its modifiers given as a number first.
    fn parse_ss3(&mut self, buffer: &mut Vec<u8>) -> Option<CharEvent> {
        let mut raw_mask = 0_u32;
        let Some(mut code) = self.read_sequence_byte(buffer) else {
            return Some(char_event(buffer, KeyEvent::from(alt('O'))));
        };
        while code.is_ascii_digit() {
            raw_mask = raw_mask
                .saturating_mul(10)
                .saturating_add(u32::from(code - b'0'));
            code = self.next_sequence_byte(buffer);
        }
        let (modifiers, _caps_lock) = parse_mask(raw_mask.saturating_sub(1));
        let key = ss3_key(code)?;
        Some(char_event(buffer, KeyEvent::new(modifiers, key)))
    }

    /// Reads up to the end of a string sequence: ST, or BEL where `allow_bel`; the terminator
    /// is not kept in `buffer`.
    fn read_until_sequence_terminator(
        &mut self,
        buffer: &mut Vec<u8>,
        allow_bel: bool,
    ) -> Option<()> {
        let mut escape = false;
        loop {
            let byte = self.read_sequence_byte(buffer)?;
            if allow_bel && byte == b'\x07' {
                buffer.pop();
                return Some(());
            }
            if escape && byte == b'\\' {
                buffer.pop();
                buffer.pop();
                return Some(());
            }
            escape = byte == b'\x1b';
        }
    }

    /// Reads the terminal's XTVERSION answer (`DCS > | text ST`), kept as the terminal's name
    /// and version.
    fn parse_xtversion(&mut self, buffer: &mut Vec<u8>) -> Option<()> {
        self.read_until_sequence_terminator(buffer, false)?;
        let version = buffer.strip_prefix(b"\x1bP>|")?;
        let xtversion = bytes2wcstring(version);
        flog!(
            reader,
            format!("Received XTVERSION response: {}", xtversion)
        );
        XTVERSION.get_or_init(|| xtversion);
        None
    }

    /// Reads an OSC sequence: the background colour's answer (OSC 11) is an event; any
    /// other OSC, or an answer that is no colour, is logged and dropped.
    fn parse_osc(&mut self, buffer: &mut Vec<u8>) -> Option<CharEvent> {
        self.read_until_sequence_terminator(buffer, /*allow_bel=*/ true)?;
        let Some(answer) = buffer.strip_prefix(b"\x1b]11;") else {
            flog!(
                reader,
                "Ignoring an OSC sequence other than the background colour's answer:",
                DisplayBytes(buffer)
            );
            return None;
        };
        match colour::read(answer) {
            Ok(background) => {
                flog!(reader, format!("Received background color {background:?}"));
                Some(query_response(QueryResponse::BackgroundColour(background)))
            }
            Err(error) => {
                flog!(
                    reader,
                    format!("Refusing the background colour answer: {}:", error.reason()),
                    DisplayBytes(answer)
                );
                None
            }
        }
    }

    /// Reads a DCS sequence: XTVERSION's and XTGETTCAP's answers.
    fn parse_dcs(&mut self, buffer: &mut Vec<u8>) -> Option<CharEvent> {
        let Some(success) = self.read_sequence_byte(buffer) else {
            return Some(char_event(buffer, KeyEvent::from(alt('P'))));
        };
        let success = match success {
            b'0' => false,
            b'1' => true,
            b'>' => return self.parse_xtversion(buffer).and(None),
            _ => return None,
        };
        if self.read_sequence_byte(buffer)? != b'+' || self.read_sequence_byte(buffer)? != b'r' {
            return None;
        }
        self.read_until_sequence_terminator(buffer, false)?;
        // \e P 1 + r Pn ST
        // \e P 0 + r msg ST
        let answer = &buffer[5..];
        if !success {
            flog!(
                reader,
                format!(
                    "Received XTGETTCAP failure response: {}",
                    bytes2wcstring(&parse_hex(answer)?),
                )
            );
            return None;
        }
        let (key, value) = match answer.iter().position(|&byte| byte == b'=') {
            Some(at) => (&answer[..at], Some(parse_hex(&answer[at + 1..])?)),
            None => (answer, None),
        };
        let key = parse_hex(key)?;
        flog!(
            reader,
            format!(
                "Received XTGETTCAP response: {}{}",
                bytes2wcstring(&key),
                value
                    .as_deref()
                    .map_or_else(String::new, |value| format!("={:?}", bytes2wcstring(value)))
            )
        );
        if key == SCROLL_CONTENT_UP_TERMINFO_CODE.as_bytes() {
            maybe_set_scroll_content_up_capability();
        } else if let Some(value) = value.filter(|_| key == XTGETTCAP_QUERY_OS_NAME.as_bytes()) {
            TERMINAL_OS_NAME.get_or_init(|| Some(bytes2wcstring(&value)));
        }
        None
    }
}

/// The key a kitty CSI sequence reports, with the modifiers, the shifted and base layout keys
/// and the text of its parameters.
fn kitty_key(
    params: &Parameters,
    key: char,
    shifted_key: Option<char>,
    base_layout_key: Option<char>,
) -> KeyEvent {
    let mask = params[1][0].saturating_sub(1);
    let explicit_modifiers = params[1][0] != 0;
    let (mut modifiers, caps_lock) = parse_mask(mask);

    // An event like "capslock-shift-=" should have a shifted codepoint ("+") to enable
    // fish to match "bind +".
    //
    // With letters that are affected by capslock, capslock and shift cancel each
    // other out ("capslock-shift-a" with a letter outside ASCII), unless there is another
    // modifier to imply that capslock should be ignored.
    //
    // So if shift is the only modifier, we should consume it, but not if the event is
    // something like "capslock-shift-delete" because delete is not affected by capslock.
    //
    // Normally, we could consume shift by translating to the shifted key.
    // While capslock is on however, we don't get a shifted key, see kitty issue
    // 8493 (<https://github.com/kovidgoyal/kitty/issues/8493>).
    //
    // Do it by trying to find out ourselves whether the key is affected by capslock.
    //
    // Alternatively, we could relax our exact matching semantics, and make "bind a"
    // match the "shift-a" event, as suggested in the kitty issue.
    if caps_lock && modifiers == Modifiers::SHIFT && !key.to_uppercase().eq(Some(key)) {
        modifiers.shift = false;
    }

    let associated_text = std::array::from_fn(|index| {
        let character = char::try_from(params[2][index]).unwrap_or_default();
        if character.is_control() {
            '\0'
        } else {
            character
        }
    });

    KeyEvent::new_with(
        modifiers,
        explicit_modifiers,
        key,
        shifted_key,
        base_layout_key,
        associated_text,
    )
}

/// The key of a kitty `CSI u` sequence; none for a key without an event or a code that is no
/// character.
fn kitty_csi_u_key(buffer: &[u8], params: &Parameters) -> Option<KeyEvent> {
    let key = match kitty_functional_key(params[0][0]) {
        KittyCode::Key(key) => key,
        KittyCode::Silent => return None,
        KittyCode::Other => {
            let Some(key) = char::from_u32(params[0][0]) else {
                invalid_sequence(buffer);
                return None;
            };
            canonicalize_keyed_control_char(key)
        }
    };
    let (Some(shifted_key), Some(base_layout_key)) =
        (char::from_u32(params[0][1]), char::from_u32(params[0][2]))
    else {
        invalid_sequence(buffer);
        return None;
    };
    Some(kitty_key(
        params,
        key,
        Some(canonicalize_keyed_control_char(shifted_key)),
        Some(base_layout_key),
    ))
}

/// What a kitty functional key code (57358 to 57454) is. Numpad keys are the same as their
/// non-numpad counterparts. Could add a numpad modifier here.
fn kitty_functional_key(code: u32) -> KittyCode {
    let key = match code {
        57361 => key::PRINT_SCREEN,
        57363 => key::MENU,
        57399..=57408 => {
            // KP_0 to KP_9.
            char::from_digit(code - 57399, 10).unwrap_or_default()
        }
        57409 => '.',
        57410 => '/',
        57411 => '*',
        57412 => '-',
        57413 => '+',
        57414 => key::ENTER,
        57415 => '=',
        57417 => key::LEFT,
        57418 => key::RIGHT,
        57419 => key::UP,
        57420 => key::DOWN,
        57421 => key::PAGE_UP,
        57422 => key::PAGE_DOWN,
        57423 => key::HOME,
        57424 => key::END,
        57425 => key::INSERT,
        57426 => key::DELETE,
        // CAPS_LOCK, SCROLL_LOCK, NUM_LOCK, PAUSE, KP_SEPARATOR, the media keys (57428 to
        // 57440: play to mute volume) and the modifiers (57441 to 57454: left shift to
        // ISO level 5 shift).
        57358..=57360 | 57362 | 57416 | 57428..=57454 => return KittyCode::Silent,
        _ => return KittyCode::Other,
    };
    KittyCode::Key(key)
}

/// The key of an SS3 sequence's final byte.
fn ss3_key(code: u8) -> Option<char> {
    Some(match code {
        b' ' => key::SPACE,
        b'A' => key::UP,
        b'B' => key::DOWN,
        b'C' => key::RIGHT,
        b'D' => key::LEFT,
        b'F' => key::END,
        b'H' => key::HOME,
        b'I' => key::TAB,
        b'M' => key::ENTER,
        b'P'..=b'S' => function_key(code - b'P' + 1),
        b'X' => '=',
        b'j' => '*',
        b'k' => '+',
        b'l' => ',',
        b'm' => '-',
        b'n' => '.',
        b'o' => '/',
        // The keypad's digits, p to y.
        b'p'..=b'y' => char::from(code - b'p' + b'0'),
        _ => return None,
    })
}

/// The cursor position report (CPR, `CSI row ; column R`), counted from 1.
fn cursor_position(buffer: &[u8], params: &Parameters) -> Option<CharEvent> {
    let (Some(y), Some(x)) = (from_one(params[0][0]), from_one(params[1][0])) else {
        return invalid_sequence(buffer);
    };
    flog!(reader, "Received cursor position report y:", y, "x:", x);
    Some(query_response(QueryResponse::CursorPosition(
        ViewportPosition { x, y },
    )))
}

/// A position counted from 1, counted from 0.
fn from_one(value: u32) -> Option<usize> {
    value
        .checked_sub(1)
        .and_then(|value| usize::try_from(value).ok())
}

/// The key of the text in `buffer` (`decoded`): its control key, or its last character; none
/// where the text was only code points the Shell keeps for itself.
fn text_event(buffer: &[u8], decoded: WString) -> Option<CharEvent> {
    let key = match buffer.last().copied().and_then(canonicalize_control_char) {
        Some(key) => KeyEvent::from(key),
        None => KeyEvent::from_raw(decoded.chars().next_back()?),
    };
    Some(CharEvent::from_key_seq(key, decoded))
}

/// Decodes `buffer` as UTF-8, `on_incomplete` adding bytes while a code point is incomplete;
/// input not UTF-8 is the refusal's event.
fn decode_utf8_at_least_one(
    buffer: &mut Vec<u8>,
    mut on_incomplete: impl FnMut(&mut Vec<u8>),
) -> Result<WString, CharEvent> {
    let mut decoded_input = WString::new();
    loop {
        match decode_utf8(&mut decoded_input, InvalidPolicy::Error, buffer) {
            DecodeState::Incomplete => on_incomplete(buffer),
            DecodeState::Complete => return Ok(decoded_input),
            DecodeState::Error => return Err(CharEvent::from_check_exit()),
        }
    }
}

/// The key event of a whole sequence, sent by `buffer`'s characters; a sequence that is not
/// UTF-8 to its end is the refusal's event.
fn char_event(buffer: &[u8], key_event: KeyEvent) -> CharEvent {
    let mut decoded = WString::new();
    match decode_utf8(&mut decoded, InvalidPolicy::Error, buffer) {
        DecodeState::Complete => CharEvent::from_key_seq(key_event, decoded),
        DecodeState::Incomplete | DecodeState::Error => CharEvent::from_check_exit(),
    }
}

/// The event of a terminal's answer.
fn query_response(response: QueryResponse) -> CharEvent {
    CharEvent::QueryResult(QueryResultEvent::Response(response))
}

/// The modifiers of a modifier mask (shift 1, alt 2, ctrl 4, super 8), and whether caps lock
/// (64) is on.
fn parse_mask(mask: u32) -> (Modifiers, bool) {
    let modifiers = Modifiers {
        ctrl: (mask & 4) != 0,
        alt: (mask & 2) != 0,
        shift: (mask & 1) != 0,
        sup: (mask & 8) != 0,
    };
    let caps_lock = (mask & 64) != 0;
    (modifiers, caps_lock)
}

/// How far bytes were decoded.
#[derive(Debug, PartialEq)]
pub(crate) enum DecodeState {
    /// The last code point needs more bytes.
    Incomplete,
    /// The bytes were decoded.
    Complete,
    /// The bytes are not UTF-8.
    Error,
}

/// What to do with input that is not UTF-8.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum InvalidPolicy {
    /// Refuse it.
    Error,
    /// Pass each byte through as its own code point.
    Passthrough,
}

/// Decode the UTF-8-encoded `buffer`.
/// On success, the result is appended to `out_seq` and [`DecodeState::Complete`] is returned.
/// [`DecodeState::Incomplete`] is returned if the buffer contains valid UTF-8
/// with the exception of the last bytes,
/// where the last 1 to 3 bytes are a prefix of the encoding of a valid char,
/// which can happen if input is read incrementally.
/// In this case `out_seq` will not be modified.
/// If other errors occur, the behavior depends on `invalid_policy`.
/// For [`InvalidPolicy::Error`], [`DecodeState::Error`] will be returned, without modifying
/// `out_seq`.
/// For [`InvalidPolicy::Passthrough`], [`DecodeState::Complete`] will be returned
/// and `out_seq` will have the individual bytes of `buffer` appended to it, each encoded using our
/// PUA encoding scheme.
pub(crate) fn decode_utf8(
    out_seq: &mut WString,
    invalid_policy: InvalidPolicy,
    buffer: &[u8],
) -> DecodeState {
    match std::str::from_utf8(buffer) {
        Ok(parsed_str) => {
            out_seq.extend(
                parsed_str
                    .chars()
                    .filter(|&character| !fish_reserved_codepoint(character)),
            );
            DecodeState::Complete
        }
        Err(error) if error.error_len().is_none() => DecodeState::Incomplete,
        Err(_) => match invalid_policy {
            InvalidPolicy::Error => {
                flog!(reader, "Illegal input encoding");
                DecodeState::Error
            }
            InvalidPolicy::Passthrough => {
                out_seq.extend(buffer.iter().copied().map(encode_byte_to_char));
                DecodeState::Complete
            }
        },
    }
}

/// Logs the refused sequence; no event.
fn invalid_sequence(buffer: &[u8]) -> Option<CharEvent> {
    flog!(
        reader,
        "Error: invalid escape sequence: ",
        DisplayBytes(buffer)
    );
    None
}

/// Bytes shown as their symbols, separated by spaces.
pub(super) struct DisplayBytes<'a>(pub(super) &'a [u8]);

impl std::fmt::Display for DisplayBytes<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let symbols: Vec<String> = self
            .0
            .iter()
            .enumerate()
            .map(|(index, &byte)| char_to_symbol(char::from(byte), index == 0).to_string())
            .collect();
        formatter.write_str(&symbols.join(" "))
    }
}
impl FloggableDisplay for DisplayBytes<'_> {}

/// The bytes of a hexadecimal text, two digits each; none for an odd length or a non-digit.
fn parse_hex(hex: &[u8]) -> Option<Vec<u8>> {
    let (pairs, odd) = hex.as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            u8::try_from(16 * high + low).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        DecodeState, DisplayBytes, InvalidPolicy, KittyCode, decode_utf8, kitty_functional_key,
        parse_hex, query_response, ss3_key,
    };
    use crate::{
        input::{
            BackgroundColour, CharEvent, ImplicitEvent, KeyEvent, QueryResponse, QueryResultEvent,
            TerminalQuery,
            input::tests::{PipeQueue, events_of},
        },
        key::{self, Key, Modifiers, ViewportPosition, alt, ctrl, function_key, shift},
        prelude::WString,
        tty_handoff::{TERMINAL_OS_NAME, XTVERSION},
    };

    /// The key event `key`, sent by `seq`.
    fn sent(key: impl Into<KeyEvent>, seq: &str) -> CharEvent {
        CharEvent::from_key_seq(key.into(), seq.into())
    }

    /// The legacy escape key.
    fn escape() -> CharEvent {
        sent(Key::from_raw(key::ESCAPE), "\x1b")
    }

    /// The one key the bytes are read as, the sequence that sent it not compared.
    fn key_of(bytes: &[u8]) -> Key {
        let events = events_of(bytes);
        assert_eq!(events.len(), 1, "one event from {bytes:?}: {events:?}");
        events[0].get_key().expect("a key").key.key
    }

    /// The key with `modifiers`.
    fn with(modifiers: Modifiers, codepoint: char) -> Key {
        Key::new(modifiers, codepoint)
    }

    mod escapes {
        use super::{
            CharEvent, ImplicitEvent, Key, KeyEvent, Modifiers, alt, escape, events_of, key, sent,
        };

        /// Verifies: REQ-SHELL-113. Technique: state-transition. Oracle: specification.
        #[test]
        fn escapes_before_a_key_are_read_as_alt_or_as_the_escape_key() {
            let text = ['\0'; 4];
            let kitty_a = KeyEvent::new_with(Modifiers::default(), true, 'a', None, None, text);
            let kitty_alt_a = KeyEvent::new_with(Modifiers::ALT, true, 'a', None, None, text);
            // The events come in the order the queue gives them: an escape left over from
            // the key after it is queued behind that key.
            for (bytes, events) in [
                (&b"A"[..], vec![sent(Key::from_single_char('A'), "A")]),
                (b"\x1b", vec![escape()]),
                (b"\x1bA", vec![sent(alt('A'), "\x1bA")]),
                (b"\x1b\x1b", vec![sent(alt(key::ESCAPE), "\x1b\x1b")]),
                (
                    b"\x1b\x1b\x1b",
                    vec![sent(alt(key::ESCAPE), "\x1b\x1b"), escape()],
                ),
                (b"\x1bP", vec![sent(alt('P'), "\x1bP")]),
                (b"\x1b\x1bP", vec![sent(alt('P'), "\x1bP"), escape()]),
                (b"\x1b\x1b[D", vec![sent(alt(key::LEFT), "\x1b\x1b[D")]),
                (b"\x1b\x1bOD", vec![sent(alt(key::LEFT), "\x1b\x1bOD")]),
                (
                    b"\x1b\x1b[97;1u",
                    vec![sent(kitty_a, "\x1b[97;1u"), escape()],
                ),
                (
                    b"\x1b\x1b[97;3u",
                    vec![sent(kitty_alt_a, "\x1b[97;3u"), escape()],
                ),
                (
                    b"\x1b\x1b[I",
                    vec![CharEvent::Implicit(ImplicitEvent::FocusIn), escape()],
                ),
            ] {
                assert_eq!(events_of(bytes), events, "{bytes:?}");
            }
        }
    }

    mod keys {
        use super::{
            CharEvent, Key, KeyEvent, KittyCode, Modifiers, WString, alt, ctrl, events_of,
            function_key, key, key_of, kitty_functional_key, shift, ss3_key, with,
        };

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn csi_sequences_are_read_as_their_keys() {
            let none = Modifiers::default();
            for (bytes, key) in [
                (&b"\x1b[A"[..], with(none, key::UP)),
                (b"\x1b[B", with(none, key::DOWN)),
                (b"\x1b[C", with(none, key::RIGHT)),
                (b"\x1b[D", with(none, key::LEFT)),
                (b"\x1b[E", with(none, '5')),
                (b"\x1b[F", with(none, key::END)),
                (b"\x1b[H", with(none, key::HOME)),
                (b"\x1b[1;5A", with(Modifiers::CTRL, key::UP)),
                (
                    b"\x1b[1;10B",
                    with(
                        Modifiers {
                            shift: true,
                            sup: true,
                            ..none
                        },
                        key::DOWN,
                    ),
                ),
                (b"\x1b[P", with(none, function_key(1))),
                (b"\x1b[Q", with(none, function_key(2))),
                (b"\x1b[S", with(none, function_key(4))),
                (b"\x1b[Z", shift(key::TAB)),
                (b"\x1b[[A", with(none, function_key(1))),
                (b"\x1b[[E", with(none, function_key(5))),
                (b"\x1b[23$", shift(function_key(11))),
                (b"\x1b[24$", shift(function_key(12))),
            ] {
                assert_eq!(key_of(bytes), key, "{bytes:?}");
            }
        }

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn csi_tilde_sequences_are_read_as_their_keys() {
            let none = Modifiers::default();
            for (number, key) in [
                (1, with(none, key::HOME)),
                (2, with(none, key::INSERT)),
                (3, with(none, key::DELETE)),
                (4, with(none, key::END)),
                (5, with(none, key::PAGE_UP)),
                (6, with(none, key::PAGE_DOWN)),
                (7, with(none, key::HOME)),
                (8, with(none, key::END)),
                (11, with(none, function_key(1))),
                (15, with(none, function_key(5))),
                (17, with(none, function_key(6))),
                (21, with(none, function_key(10))),
                (23, with(none, function_key(11))),
                (24, with(none, function_key(12))),
                (25, shift(function_key(3))),
                (26, shift(function_key(4))),
                (28, shift(function_key(5))),
                (29, shift(function_key(6))),
                (31, shift(function_key(7))),
                (32, shift(function_key(8))),
                (33, shift(function_key(9))),
                (34, shift(function_key(10))),
            ] {
                let bytes = format!("\x1b[{number}~");
                assert_eq!(key_of(bytes.as_bytes()), key, "{bytes:?}");
            }
            // xterm's modifyOtherKeys: CSI 27 ; modifiers ; code ~.
            assert_eq!(key_of(b"\x1b[27;5;97~"), ctrl('a'));
        }

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn kitty_sequences_are_read_as_their_keys_and_texts() {
            let none = Modifiers::default();
            assert_eq!(key_of(b"\x1b[97u"), with(none, 'a'));
            assert_eq!(key_of(b"\x1b[97;5u"), ctrl('a'));
            assert_eq!(key_of(b"\x1b[57399u"), with(none, '0'));
            assert_eq!(key_of(b"\x1b[57414;3u"), alt(key::ENTER));
            assert_eq!(
                key_of(b"\x1b[57427u"),
                with(none, '\u{e053}'),
                "KP_BEGIN: no key of ours"
            );
            // Caps lock and shift cancel out on a letter, not on delete.
            assert_eq!(key_of(b"\x1b[97;66u"), with(none, 'a'));
            assert_eq!(key_of(b"\x1b[57426;66u"), shift(key::DELETE));
            let events = events_of(b"\x1b[97:65:113;2;65u");
            let event = events[0].get_key().expect("a key");
            let expected = KeyEvent::new_with(
                Modifiers::SHIFT,
                true,
                'a',
                Some('A'),
                Some('q'),
                ['A', '\0', '\0', '\0'],
            );
            assert_eq!(event.key, expected);
            assert_eq!(event.seq, WString::from("\x1b[97:65:113;2;65u"));
        }

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn kitty_functional_codes_are_keys_silent_or_other() {
            for (code, kind) in [
                (57358, KittyCode::Silent),
                (57360, KittyCode::Silent),
                (57361, KittyCode::Key(key::PRINT_SCREEN)),
                (57362, KittyCode::Silent),
                (57363, KittyCode::Key(key::MENU)),
                (57364, KittyCode::Other),
                (57399, KittyCode::Key('0')),
                (57408, KittyCode::Key('9')),
                (57409, KittyCode::Key('.')),
                (57410, KittyCode::Key('/')),
                (57411, KittyCode::Key('*')),
                (57412, KittyCode::Key('-')),
                (57413, KittyCode::Key('+')),
                (57414, KittyCode::Key(key::ENTER)),
                (57415, KittyCode::Key('=')),
                (57416, KittyCode::Silent),
                (57417, KittyCode::Key(key::LEFT)),
                (57418, KittyCode::Key(key::RIGHT)),
                (57419, KittyCode::Key(key::UP)),
                (57420, KittyCode::Key(key::DOWN)),
                (57421, KittyCode::Key(key::PAGE_UP)),
                (57422, KittyCode::Key(key::PAGE_DOWN)),
                (57423, KittyCode::Key(key::HOME)),
                (57424, KittyCode::Key(key::END)),
                (57425, KittyCode::Key(key::INSERT)),
                (57426, KittyCode::Key(key::DELETE)),
                (57427, KittyCode::Other),
                (57428, KittyCode::Silent),
                (57454, KittyCode::Silent),
                (57455, KittyCode::Other),
                (97, KittyCode::Other),
            ] {
                assert_eq!(kitty_functional_key(code), kind, "{code}");
            }
            assert!(
                events_of(b"\x1b[57441;2u").is_empty(),
                "a modifier alone is no event"
            );
        }

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn ss3_sequences_are_read_as_their_keys() {
            for (code, key) in [
                (b' ', key::SPACE),
                (b'A', key::UP),
                (b'B', key::DOWN),
                (b'C', key::RIGHT),
                (b'D', key::LEFT),
                (b'F', key::END),
                (b'H', key::HOME),
                (b'I', key::TAB),
                (b'M', key::ENTER),
                (b'P', function_key(1)),
                (b'S', function_key(4)),
                (b'X', '='),
                (b'j', '*'),
                (b'k', '+'),
                (b'l', ','),
                (b'm', '-'),
                (b'n', '.'),
                (b'o', '/'),
                (b'p', '0'),
                (b'y', '9'),
            ] {
                assert_eq!(ss3_key(code), Some(key), "{code}");
            }
            assert_eq!(ss3_key(b'z'), None);
            assert_eq!(key_of(b"\x1bO5Q"), ctrl(function_key(2)));
            assert_eq!(
                key_of(b"\x1bOR"),
                Key::new(Modifiers::default(), function_key(3))
            );
            assert_eq!(events_of(b"\x1bOz"), [] as [CharEvent; 0]);
            assert_eq!(key_of(b"\x1bO"), alt('O'));
            assert_eq!(key_of(b"\x1b["), alt('['));
        }
    }

    mod refusals {
        use super::{CharEvent, Key, Modifiers, events_of, key_of};

        /// Verifies: REQ-SHELL-115. Technique: partition. Oracle: specification.
        #[test]
        fn a_sequence_the_shell_cannot_read_is_dropped_up_to_the_refusal() {
            for bytes in [
                &b"\x1b[4294967296"[..],
                b"\x1b[1<",
                b"\x1b[1\x01",
                b"\x1b[[Z",
                b"\x1b[0R",
                b"\x1b[1;0R",
                b"\x1b[27;5;1114112~",
                b"\x1b[1114112u",
                b"\x1b[97:1114112u",
                b"\x1b[M\x10",
                b"\x1b[M\x20\x20",
                b"\x1b[M\x20\x21\x20",
                b"\x1b[?1$y",
                b"\x1b[25$x",
                b"\x1b[99~",
                b"\x1b[tab",
                b"\x1b[Tabcdef",
                b"\x1b[z",
                b"\x1b[5c",
            ] {
                assert_eq!(events_of(bytes), [] as [CharEvent; 0], "{bytes:?}");
            }
            // What follows the refusal is read anew.
            assert_eq!(key_of(b"\x1b[4294967296A"), Key::from_single_char('A'));
            // A sequence that ends in a byte that is no UTF-8 is refused as such.
            assert_eq!(events_of(b"\x1b[23$\xc3"), [CharEvent::from_check_exit()]);
            // Sixteen parameters end the parameters.
            assert_eq!(
                key_of(b"\x1b[1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;A"),
                Key::new(Modifiers::default(), crate::key::UP)
            );
        }
    }

    mod answers {
        use super::{
            BackgroundColour, CharEvent, QueryResponse, TERMINAL_OS_NAME, ViewportPosition,
            XTVERSION, events_of, query_response,
        };

        /// Verifies: REQ-SHELL-116. Technique: syntax. Oracle: specification.
        #[test]
        fn device_attributes_and_cursor_position_are_answers() {
            assert_eq!(
                events_of(b"\x1b[?62;22c\x1b[3;7R"),
                [
                    query_response(QueryResponse::PrimaryDeviceAttribute),
                    query_response(QueryResponse::CursorPosition(ViewportPosition {
                        x: 6,
                        y: 2
                    })),
                ]
            );
        }

        /// Verifies: REQ-SHELL-129. Technique: syntax. Oracle: specification.
        #[test]
        fn the_background_colour_is_read_from_osc_11_ended_by_st_or_bel() {
            let white = BackgroundColour::new(0xffff, 0xffff, 0xffff);
            let black = BackgroundColour::new(0, 0, 0);
            assert_eq!(
                events_of(b"\x1b]11;rgb:ffff/ffff/ffff\x1b\\\x1b]11;#000\x07"),
                [
                    query_response(QueryResponse::BackgroundColour(white)),
                    query_response(QueryResponse::BackgroundColour(black)),
                ]
            );
            for bytes in [
                &b"\x1b]11;nonsense\x07"[..],
                b"\x1b]10;rgb:1/1/1\x07",
                b"\x1b]11;rgb:1/1/1",
            ] {
                assert_eq!(events_of(bytes), [] as [CharEvent; 0], "{bytes:?}");
            }
        }

        /// Verifies: REQ-SHELL-116. Technique: syntax. Oracle: specification.
        #[test]
        fn xtversion_and_xtgettcap_answers_are_kept_and_no_events() {
            for bytes in [
                &b"\x1bP>|aoshm6-test 1\x1b\\"[..],
                b"\x1bP>x\x1b\\",
                b"\x1bP1+r696e646e\x1b\\",
                b"\x1bP1+r71756572792d6f732d6e616d65=4c696e7578\x1b\\",
                b"\x1bP1+r6869=6869\x1b\\",
                b"\x1bP1+r6869\x1b\\",
                b"\x1bP0+r696e646e\x1b\\",
                b"\x1bP0+r6\x1b\\",
                b"\x1bP1+rzz\x1b\\",
                b"\x1bP1+r6869=zz\x1b\\",
                b"\x1bP2",
                b"\x1bP1x",
                b"\x1bP1+x",
                b"\x1bP1+r6869",
                b"\x1b[?1u",
            ] {
                assert_eq!(events_of(bytes), [] as [CharEvent; 0], "{bytes:?}");
            }
            assert!(XTVERSION.get().is_some());
            assert!(TERMINAL_OS_NAME.get().is_some());
        }
    }

    mod events {
        use super::{CharEvent, ImplicitEvent, PipeQueue, ViewportPosition, events_of};
        use crate::input::InputEventQueuer as _;

        /// Verifies: REQ-SHELL-118. Technique: partition. Oracle: specification.
        #[test]
        fn focus_a_left_click_and_a_theme_change_are_events() {
            let click =
                CharEvent::Implicit(ImplicitEvent::MouseLeft(ViewportPosition { x: 4, y: 2 }));
            assert_eq!(
                events_of(b"\x1b[I\x1b[O\x1b[<0;5;3M\x1b[M\x20\x25\x23\x1b[?997;1n\x1b[?997;2n"),
                [
                    CharEvent::Implicit(ImplicitEvent::FocusIn),
                    CharEvent::Implicit(ImplicitEvent::FocusOut),
                    click.clone(),
                    click,
                    CharEvent::Implicit(ImplicitEvent::NewColourTheme),
                    CharEvent::Implicit(ImplicitEvent::NewColourTheme),
                ]
            );
            for bytes in [
                &b"\x1b[<0;5;3m"[..],
                b"\x1b[<2;5;3M",
                b"\x1b[<4;5;3M",
                b"\x1b[m",
                b"\x1b[?997;3n",
                b"\x1b[?996;1n",
            ] {
                assert_eq!(events_of(bytes), [] as [CharEvent; 0], "{bytes:?}");
            }
        }

        /// Verifies: REQ-SHELL-118. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_bracketed_paste_keeps_its_bytes_and_is_no_keys() {
            let mut queue = PipeQueue::reading(b"\x1b[200~ab\n\x1b[I");
            assert_eq!(queue.readch(), CharEvent::Implicit(ImplicitEvent::FocusIn));
            assert_eq!(
                queue.get_input_data().paste_buffer.as_deref(),
                Some(&b"ab\n"[..])
            );
            queue.pipe.write(b"\x1b[201~");
            queue.pipe.close();
            assert_eq!(queue.readch(), CharEvent::Implicit(ImplicitEvent::Eof));
            assert!(!queue.paste_is_buffering());
        }
    }

    mod texts {
        use super::{
            CharEvent, DecodeState, DisplayBytes, InvalidPolicy, Key, KeyEvent, PipeQueue,
            QueryResultEvent, TerminalQuery, WString, decode_utf8, events_of, parse_hex, sent,
        };
        use crate::input::{InputEventQueuer as _, InputEventQueuerExt as _};

        /// Verifies: REQ-SHELL-120. Technique: partition. Oracle: specification.
        #[test]
        fn input_not_utf_8_is_refused_or_passed_through_by_policy() {
            assert_eq!(
                events_of(b"\xc3\xa4"),
                [sent(Key::from_raw('\u{e4}'), "\u{e4}")]
            );
            assert_eq!(events_of(b"\xff"), [CharEvent::from_check_exit()]);
            assert_eq!(
                events_of(b"\xc3"),
                [CharEvent::from_check_exit()],
                "cut off"
            );
            assert_eq!(
                events_of(b"\xef\xb7\x90"),
                [] as [CharEvent; 0],
                "a reserved code point"
            );
            assert_eq!(events_of(b"\x01"), [sent(crate::key::ctrl('a'), "\x01")]);

            let mut decoded = WString::new();
            assert_eq!(
                decode_utf8(&mut decoded, InvalidPolicy::Error, b"\xe2\x82"),
                DecodeState::Incomplete
            );
            assert_eq!(
                decode_utf8(&mut decoded, InvalidPolicy::Passthrough, b"\xe2\x82"),
                DecodeState::Incomplete
            );
            assert!(decoded.is_empty());
            assert_eq!(
                decode_utf8(&mut decoded, InvalidPolicy::Error, b"a\xff"),
                DecodeState::Error
            );
            assert_eq!(
                decode_utf8(&mut decoded, InvalidPolicy::Passthrough, b"a\xff"),
                DecodeState::Complete
            );
            assert_eq!(decoded.len(), 2, "each byte its own code point");
        }

        /// Verifies: REQ-SHELL-262. Technique: decision-table. Oracle: specification.
        #[test]
        fn while_a_query_waits_keys_queue_behind_and_the_interrupt_key_ends_it() {
            let mut queue = PipeQueue::reading(b"");
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            queue.enqueue_event_interrupted_by(CharEvent::from_char('a'), 0);
            queue.enqueue_event_interrupted_by(CharEvent::from_check_exit(), 3);
            queue.enqueue_event_interrupted_by(CharEvent::from_char('b'), 3);
            assert_eq!(
                queue.queued(),
                [
                    CharEvent::from_check_exit(),
                    CharEvent::from_char('a'),
                    CharEvent::from_char('b')
                ]
            );
            queue.enqueue_event_interrupted_by(
                CharEvent::from_key(KeyEvent::from_single_byte(3)),
                3,
            );
            assert!(!queue.is_blocked_querying());
            assert_eq!(
                queue.queued(),
                [CharEvent::QueryResult(QueryResultEvent::Interrupted)]
            );
            queue.enqueue_event(CharEvent::from_char('c'));
            assert_eq!(queue.queued(), [CharEvent::from_char('c')]);
        }

        /// Verifies: REQ-SHELL-116. Technique: partition. Oracle: specification.
        #[test]
        fn hexadecimal_answers_are_read_two_digits_a_byte() {
            assert_eq!(parse_hex(b"3d"), Some(vec![0x3d]));
            assert_eq!(parse_hex(b"6869"), Some(b"hi".to_vec()));
            assert_eq!(parse_hex(b""), Some(vec![]));
            assert_eq!(parse_hex(b"3"), None);
            assert_eq!(parse_hex(b"3g"), None);
            assert_eq!(parse_hex(b"g3"), None);
            assert_eq!(DisplayBytes(b"ab").to_string(), "a b");
        }
    }
}
