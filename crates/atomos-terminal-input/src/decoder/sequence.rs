// SPDX-License-Identifier: Apache-2.0

//! What a whole sequence says: a control sequence's parameters and final
//! byte, a single shift's byte, a string's text.
//!
//! The keys are xterm's (ctlseqs, "PC-Style Function Keys", "VT220-Style
//! Function Keys"), the Linux console's (`console_codes(4)`; its keymap's
//! `ESC [ 1 ~` to `ESC [ 6 ~`, `ESC [ G` for the keypad's middle key) and
//! kitty's (its keyboard protocol: `CSI code ; modifiers u`, the
//! functional keys' table, and the legacy forms it keeps, with F3 as `CSI
//! 13 ~` so that it is never taken for a cursor position).

use super::{CSI, Decoder, Step};
use crate::event::{Event, Focus};
use crate::key::{Key, KeyCode, Keypad, Kind, Media, ModifierKey, Modifiers};
use crate::mouse::Mouse;
use crate::reply::{Colour, ModeState, Query, Reply};

/// A field of a control sequence's parameters, between `;`: its parts,
/// between `:`, each a number or empty.
type Field = Vec<Option<u32>>;

impl Decoder {
    /// What the whole control sequence `whole` (its introducer, `ESC [` or
    /// CSI's C1 code, to its final byte) says, `body` being what follows
    /// its introducer.
    pub(super) fn control(&self, body: &[u8], whole: &[u8]) -> Step {
        match self.said(body) {
            // Its end comes in the form it opened in.
            Some(Said::Paste) => Step::Paste {
                raw: whole.first() == Some(&CSI),
            },
            Some(Said::Key(key)) => Step::Event(Event::Key(key)),
            Some(Said::Event(event)) => Step::Event(event),
            None => Step::Event(Event::Unrecognised(whole.to_vec())),
        }
    }

    /// What a control sequence says by `body`, its bytes after its
    /// introducer: none where it says nothing known.
    fn said(&self, body: &[u8]) -> Option<Said> {
        let (&last, body) = body.split_last()?;
        let (marker, body) = match body.first() {
            Some(&marker @ b'<'..=b'?') => (Some(marker), &body[1..]),
            _ => (None, body),
        };
        let split = body
            .iter()
            .position(|byte| (0x20..=0x2f).contains(byte))
            .unwrap_or(body.len());
        let (parameters, intermediates) = body.split_at(split);
        if intermediates
            .iter()
            .any(|byte| !(0x20..=0x2f).contains(byte))
        {
            return None;
        }
        let fields = fields(parameters)?;
        match (marker, intermediates, last) {
            (None, b"", b'u') => kitty(&fields).map(Said::Key),
            // The paste's opening mark only while the program set the mode.
            (None, b"", b'~') => {
                tilde(&fields).filter(|said| self.bracketing || !matches!(said, Said::Paste))
            }
            // A cursor position report while one is awaited, and never a
            // key: xterm's F3 with a modifier, `CSI 1 ; m R`, is also the
            // report of a cursor in the first row, which any program can
            // ask for (ctlseqs, "Device Status Report": "it is possible
            // for this sequence to be sent by a function key").
            (None, b"", b'R') => {
                if !self.awaits(Query::CursorPosition) {
                    return None;
                }
                let [row, column] = numbers(&fields)?;
                Some(Said::Event(Event::Reply(Reply::CursorPosition {
                    row: u16::try_from(row.checked_sub(1)?).ok()?,
                    column: u16::try_from(column.checked_sub(1)?).ok()?,
                })))
            }
            (None, b"", b'I') if fields.is_empty() => {
                Some(Said::Event(Event::Focus(Focus::Gained)))
            }
            (None, b"", b'O') if fields.is_empty() => Some(Said::Event(Event::Focus(Focus::Lost))),
            (None, b"", _) => lettered(&fields, last).map(Said::Key),
            (Some(b'?'), b"", b'u') => {
                let [flags] = numbers(&fields)?;
                Some(Said::Event(Event::Reply(Reply::KeyboardFlags(
                    u16::try_from(flags).ok()?,
                ))))
            }
            (Some(b'?'), b"", b'c') => {
                // An empty attribute -- kitty ends its list with one,
                // `CSI ? 62 ; c` -- says nothing.
                let attributes = fields
                    .iter()
                    .filter(|field| field.as_slice() != [None])
                    .map(|field| match field.as_slice() {
                        [Some(number)] => u16::try_from(*number).ok(),
                        _ => None,
                    })
                    .collect::<Option<Vec<u16>>>()?;
                Some(Said::Event(Event::Reply(Reply::PrimaryAttributes(
                    attributes,
                ))))
            }
            (Some(b'?'), b"$", b'y') => {
                let [mode, state] = numbers(&fields)?;
                Some(Said::Event(Event::Reply(Reply::Mode {
                    mode: u16::try_from(mode).ok()?,
                    state: ModeState::reported(state)?,
                })))
            }
            (Some(b'<'), b"", b'M' | b'm') => {
                let [value, column, row] = numbers(&fields)?;
                Mouse::reported(value, column, row, last == b'm')
                    .map(|mouse| Said::Event(Event::Mouse(mouse)))
            }
            _ => None,
        }
    }
}

/// What a known control sequence says.
enum Said {
    /// A key.
    Key(Key),
    /// Another event.
    Event(Event),
    /// A bracketed paste begins.
    Paste,
}

/// What a single shift says by `body`, its parameters and its byte after
/// its introducer (`ESC O` or SS3's C1 code): xterm's application cursor
/// keys, Home and End, F1 to F4 and the application keypad ("PC-Style
/// Function Keys", "VT220-Style Function Keys"); nothing where it is no
/// key.
pub(super) fn single_shift(body: &[u8]) -> Option<Key> {
    body.split_last().and_then(|(&last, parameters)| {
        let fields = fields(parameters)?;
        // The VT220's numbered keys behind a single shift: VTE's keypad
        // Delete with Num Lock and Alt or Control, `ESC O 3 ~`.
        if last == b'~' {
            return match tilde(&fields)? {
                Said::Key(key) => Some(key),
                _ => None,
            };
        }
        let code = match last {
            b'j' => KeyCode::Keypad(Keypad::Multiply),
            b'k' => KeyCode::Keypad(Keypad::Add),
            b'l' => KeyCode::Keypad(Keypad::Separator),
            b'm' => KeyCode::Keypad(Keypad::Subtract),
            b'n' => KeyCode::Keypad(Keypad::Decimal),
            b'o' => KeyCode::Keypad(Keypad::Divide),
            b'p'..=b'y' => KeyCode::Keypad(Keypad::Digit(last - b'p')),
            b'X' => KeyCode::Keypad(Keypad::Equal),
            b'M' => KeyCode::Keypad(Keypad::Enter),
            b'I' => KeyCode::Keypad(Keypad::Tab),
            b' ' => KeyCode::Keypad(Keypad::Space),
            _ => lettered_code(last)?,
        };
        let (modifiers, kind) = match fields.as_slice() {
            [] => (Modifiers::NONE, Kind::Press),
            [field] => modifiers_and_kind(Some(field.as_slice()))?,
            _ => return None,
        };
        Some(Key {
            kind,
            ..Key::pressed(code, modifiers)
        })
    })
}

/// What a string says, with its introducer (`ESC ]`, `ESC P` ..., or its
/// C1 code, raw or in UTF-8): the background's colour (`OSC 11 ; rgb:...`), or nothing
/// known.
pub(super) fn string(kept: Vec<u8>) -> Event {
    let colour = kept
        .strip_prefix(b"\x1b]11;")
        .or_else(|| kept.strip_prefix(b"\x9d11;"))
        .or_else(|| kept.strip_prefix(b"\xc2\x9d11;"))
        .filter(|_| kept.len() < super::STRING_LIMIT)
        .and_then(Colour::reported);
    match colour {
        Some(colour) => Event::Reply(Reply::Background(colour)),
        None => Event::Unrecognised(kept),
    }
}

/// The fields of `parameters`, none where a byte or a number is not one a
/// parameter holds.
fn fields(parameters: &[u8]) -> Option<Vec<Field>> {
    if parameters.is_empty() {
        return Some(Vec::new());
    }
    parameters
        .split(|byte| *byte == b';')
        .map(|field| {
            field
                .split(|byte| *byte == b':')
                .map(|part| {
                    if part.is_empty() {
                        return Some(None);
                    }
                    part.iter()
                        .try_fold(0_u32, |number, byte| {
                            let digit = char::from(*byte).to_digit(10)?;
                            number.checked_mul(10)?.checked_add(digit)
                        })
                        .map(Some)
                })
                .collect()
        })
        .collect()
}

/// The `N` fields of `fields`, each one number and nothing else.
fn numbers<const N: usize>(fields: &[Field]) -> Option<[u32; N]> {
    let mut numbers = [0; N];
    if fields.len() != N {
        return None;
    }
    for (number, field) in numbers.iter_mut().zip(fields) {
        let [Some(value)] = field.as_slice() else {
            return None;
        };
        *number = *value;
    }
    Some(numbers)
}

/// The modifiers and the kind a field `modifiers:kind` says, where it is
/// there.
fn modifiers_and_kind(field: Option<&[Option<u32>]>) -> Option<(Modifiers, Kind)> {
    let Some(parts) = field else {
        return Some((Modifiers::NONE, Kind::Press));
    };
    let modifiers = Modifiers::from_parameter(parts.first().copied().flatten())?;
    let kind = match parts.get(1).copied().flatten() {
        None | Some(1) => Kind::Press,
        Some(2) => Kind::Repeat,
        Some(3) => Kind::Release,
        Some(_) => return None,
    };
    (parts.len() <= 2).then_some((modifiers, kind))
}

/// A key of `CSI 1 ; modifiers <letter>` or `CSI <letter>`: the arrows,
/// Home, End, the keypad's middle key, F1 to F4, and Shift with Tab
/// (`CSI Z`).
fn lettered(fields: &[Field], last: u8) -> Option<Key> {
    let code = match last {
        b'Z' => KeyCode::Tab,
        _ => lettered_code(last)?,
    };
    let (mut modifiers, kind) = match fields {
        [] => (Modifiers::NONE, Kind::Press),
        [first, rest @ ..] if rest.len() <= 1 && matches!(first.as_slice(), [None | Some(1)]) => {
            modifiers_and_kind(rest.first().map(Vec::as_slice))?
        }
        _ => return None,
    };
    if last == b'Z' {
        modifiers = modifiers | Modifiers::SHIFT;
    }
    Some(Key {
        kind,
        ..Key::pressed(code, modifiers)
    })
}

/// The key a final letter names, in a control sequence and after a single
/// shift alike.
const fn lettered_code(last: u8) -> Option<KeyCode> {
    Some(match last {
        b'A' => KeyCode::Up,
        b'B' => KeyCode::Down,
        b'C' => KeyCode::Right,
        b'D' => KeyCode::Left,
        // xterm's "Begin" and the Linux console's keypad 5.
        b'E' | b'G' => KeyCode::Begin,
        b'F' => KeyCode::End,
        b'H' => KeyCode::Home,
        b'P' => KeyCode::Function(1),
        b'Q' => KeyCode::Function(2),
        b'R' => KeyCode::Function(3),
        b'S' => KeyCode::Function(4),
        _ => return None,
    })
}

/// A sequence `CSI number ; modifiers ~`: the editing keys and the
/// function keys by the VT220's numbers, the paste's opening mark, and
/// xterm's `modifyOtherKeys` form `CSI 27 ; modifiers ; code ~`.
fn tilde(fields: &[Field]) -> Option<Said> {
    let (first, rest) = fields.split_first()?;
    let [Some(number)] = first.as_slice() else {
        return None;
    };
    if *number == 27 {
        let [modifiers, code] = rest else {
            return None;
        };
        let [Some(code)] = code.as_slice() else {
            return None;
        };
        let (modifiers, kind) = modifiers_and_kind(Some(modifiers.as_slice()))?;
        let code = if (0xff80..=0xffbd).contains(code) {
            keypad_keysym(*code)?
        } else {
            unicode_code(*code)?
        };
        return Some(Said::Key(Key {
            kind,
            ..Key::pressed(code, modifiers)
        }));
    }
    if *number == 200 && rest.is_empty() {
        return Some(Said::Paste);
    }
    let code = match number {
        1 | 7 => KeyCode::Home,
        2 => KeyCode::Insert,
        3 => KeyCode::Delete,
        4 | 8 => KeyCode::End,
        5 => KeyCode::PageUp,
        6 => KeyCode::PageDown,
        11..=15 => KeyCode::Function(u8::try_from(number - 10).ok()?),
        17..=21 => KeyCode::Function(u8::try_from(number - 11).ok()?),
        23..=26 => KeyCode::Function(u8::try_from(number - 12).ok()?),
        28 | 29 => KeyCode::Function(u8::try_from(number - 13).ok()?),
        31..=34 => KeyCode::Function(u8::try_from(number - 14).ok()?),
        // kitty's keypad Begin, where it is no `CSI E`.
        57_427 => KeyCode::Keypad(Keypad::Begin),
        _ => return None,
    };
    let (modifiers, kind) = match rest {
        [] => (Modifiers::NONE, Kind::Press),
        [field] => modifiers_and_kind(Some(field.as_slice()))?,
        _ => return None,
    };
    Some(Said::Key(Key {
        kind,
        ..Key::pressed(code, modifiers)
    }))
}

/// A key of kitty's protocol: `CSI code:shifted:base ; modifiers:kind ;
/// text u`.
fn kitty(fields: &[Field]) -> Option<Key> {
    let (codes, rest) = fields.split_first()?;
    let (code, alternates) = codes.split_first()?;
    let code = unicode_code((*code)?)?;
    let alternate = |place: usize| -> Option<Option<char>> {
        match alternates.get(place).copied().flatten() {
            None => Some(None),
            Some(value) => typed(value).map(Some),
        }
    };
    let shifted = alternate(0)?;
    let base = alternate(1)?;
    if alternates.len() > 2 {
        return None;
    }
    let (modifiers, kind) = modifiers_and_kind(rest.first().map(Vec::as_slice))?;
    let text = match rest.get(1) {
        None => None,
        Some(points) => Some(
            points
                .iter()
                .map(|point| typed((*point)?))
                .collect::<Option<String>>()?,
        ),
    };
    if rest.len() > 2 {
        return None;
    }
    Some(Key {
        code,
        modifiers,
        kind,
        shifted,
        base,
        text,
    })
}

/// The character a code point of kitty's alternates and text is: none
/// where it is no character or a control character, which a key's text
/// never holds and which, written back to a terminal, would act.
fn typed(code: u32) -> Option<char> {
    char::from_u32(code).filter(|character| !character.is_control())
}

/// The key a Unicode code of kitty's protocol and of xterm's
/// `modifyOtherKeys` names: Enter, Tab, Backspace and Escape by their
/// ASCII codes, kitty's functional keys in the Private Use Area from
/// 57,344, and a character by itself.
fn unicode_code(code: u32) -> Option<KeyCode> {
    Some(match code {
        13 => KeyCode::Enter,
        9 => KeyCode::Tab,
        8 | 127 => KeyCode::Backspace,
        27 => KeyCode::Escape,
        57_358 => KeyCode::CapsLock,
        57_359 => KeyCode::ScrollLock,
        57_360 => KeyCode::NumLock,
        57_361 => KeyCode::PrintScreen,
        57_362 => KeyCode::Pause,
        57_363 => KeyCode::Menu,
        57_376..=57_398 => KeyCode::Function(u8::try_from(code - 57_376 + 13).ok()?),
        57_399..=57_427 => KeyCode::Keypad(entry(&KEYPAD, 57_399, code)?),
        57_428..=57_440 => KeyCode::Media(entry(&MEDIA, 57_428, code)?),
        57_441..=57_454 => KeyCode::Modifier(entry(&MODIFIER_KEYS, 57_441, code)?),
        // A gap in kitty's table of functional keys: no key.
        57_364..=57_375 => return None,
        _ => KeyCode::Character(typed(code)?),
    })
}

/// The keypad key an X keysym of the keypad names (X11's `keysymdef.h`,
/// `XK_KP_Space` 0xff80 to `XK_KP_Equal` 0xffbd), which foot sends for a
/// keypad key in `modifyOtherKeys`'s form where xterm's other keys send
/// their character: none for the keypad's F1 to F4 and the codes between
/// that name no key.
fn keypad_keysym(code: u32) -> Option<KeyCode> {
    let keypad = match code {
        0xff80 => Keypad::Space,
        0xff89 => Keypad::Tab,
        0xff8d => Keypad::Enter,
        0xff95..=0xff9f => entry(&KEYPAD_KEYSYMS, 0xff95, code)?,
        0xffaa => Keypad::Multiply,
        0xffab => Keypad::Add,
        0xffac => Keypad::Separator,
        0xffad => Keypad::Subtract,
        0xffae => Keypad::Decimal,
        0xffaf => Keypad::Divide,
        0xffb0..=0xffb9 => Keypad::Digit(u8::try_from(code - 0xffb0).ok()?),
        0xffbd => Keypad::Equal,
        _ => return None,
    };
    Some(KeyCode::Keypad(keypad))
}

/// The keypad's editing and cursor keys, in the order of their X keysyms
/// from `XK_KP_Home`, 0xff95.
const KEYPAD_KEYSYMS: [Keypad; 11] = [
    Keypad::Home,
    Keypad::Left,
    Keypad::Up,
    Keypad::Right,
    Keypad::Down,
    Keypad::PageUp,
    Keypad::PageDown,
    Keypad::End,
    Keypad::Begin,
    Keypad::Insert,
    Keypad::Delete,
];

/// kitty's keypad keys, in the order of their codes from 57,399.
const KEYPAD: [Keypad; 29] = [
    Keypad::Digit(0),
    Keypad::Digit(1),
    Keypad::Digit(2),
    Keypad::Digit(3),
    Keypad::Digit(4),
    Keypad::Digit(5),
    Keypad::Digit(6),
    Keypad::Digit(7),
    Keypad::Digit(8),
    Keypad::Digit(9),
    Keypad::Decimal,
    Keypad::Divide,
    Keypad::Multiply,
    Keypad::Subtract,
    Keypad::Add,
    Keypad::Enter,
    Keypad::Equal,
    Keypad::Separator,
    Keypad::Left,
    Keypad::Right,
    Keypad::Up,
    Keypad::Down,
    Keypad::PageUp,
    Keypad::PageDown,
    Keypad::Home,
    Keypad::End,
    Keypad::Insert,
    Keypad::Delete,
    Keypad::Begin,
];

/// kitty's media keys, in the order of their codes from 57,428.
const MEDIA: [Media; 13] = [
    Media::Play,
    Media::Pause,
    Media::PlayPause,
    Media::Reverse,
    Media::Stop,
    Media::FastForward,
    Media::Rewind,
    Media::TrackNext,
    Media::TrackPrevious,
    Media::Record,
    Media::LowerVolume,
    Media::RaiseVolume,
    Media::MuteVolume,
];

/// kitty's modifier keys, in the order of their codes from 57,441.
const MODIFIER_KEYS: [ModifierKey; 14] = [
    ModifierKey::LeftShift,
    ModifierKey::LeftControl,
    ModifierKey::LeftAlt,
    ModifierKey::LeftSuper,
    ModifierKey::LeftHyper,
    ModifierKey::LeftMeta,
    ModifierKey::RightShift,
    ModifierKey::RightControl,
    ModifierKey::RightAlt,
    ModifierKey::RightSuper,
    ModifierKey::RightHyper,
    ModifierKey::RightMeta,
    ModifierKey::IsoLevel3Shift,
    ModifierKey::IsoLevel5Shift,
];

/// The entry of `table` for kitty's code `code`, the table's first entry
/// being the code `first`'s.
fn entry<T: Copy>(table: &[T], first: u32, code: u32) -> Option<T> {
    table
        .get(usize::try_from(code.checked_sub(first)?).ok()?)
        .copied()
}
