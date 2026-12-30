// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/key.rs`; its message look-up cut, its key parser
//! split into functions and its tests by concern.
//!
//! A key as `bind` names it -- a character or a named key, with the
//! modifiers held -- its one notation, read and printed
//! (`doc_src/cmds/bind.rst`: `ctrl-x`, `alt-left`, `f5`, `comma`), and the
//! canonical form that the terminal's bytes and a binding's names are both
//! brought to, so that they can be compared. A module of its own because the
//! decoder of the terminal's input, the bindings and the `bind` builtin all
//! speak in keys.

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};
use atomos_aosh_fallback::fish_wcwidth;
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_widestring::{
    L, SPECIAL_KEY_ENCODE_BASE, WExt as _, WString, char_offset, decode_byte_from_char, wstr,
};

use crate::flog::FloggableDebug;
use crate::reader::get_terminal_mode_on_startup;
use crate::sprintf;
use crate::wutil::fish_wcstoul;

/// The character a named key is kept as: one of a run of the private use
/// area that fish reserves for them.
const fn special_key_char(offset: u8) -> char {
    char_offset(SPECIAL_KEY_ENCODE_BASE, offset as u32)
}

/// The key Backspace.
pub(crate) const BACKSPACE: char = special_key_char(0);
/// The key Delete.
pub(crate) const DELETE: char = special_key_char(1);
/// The key Escape.
pub(crate) const ESCAPE: char = special_key_char(2);
/// The key Enter.
pub(crate) const ENTER: char = special_key_char(3);
/// The arrow up.
pub(crate) const UP: char = special_key_char(4);
/// The arrow down.
pub(crate) const DOWN: char = special_key_char(5);
/// The arrow left.
pub(crate) const LEFT: char = special_key_char(6);
/// The arrow right.
pub(crate) const RIGHT: char = special_key_char(7);
/// The key Page Up.
pub(crate) const PAGE_UP: char = special_key_char(8);
/// The key Page Down.
pub(crate) const PAGE_DOWN: char = special_key_char(9);
/// The key Home.
pub(crate) const HOME: char = special_key_char(10);
/// The key End.
pub(crate) const END: char = special_key_char(11);
/// The key Insert.
pub(crate) const INSERT: char = special_key_char(12);
/// The key Tab.
pub(crate) const TAB: char = special_key_char(13);
/// The space bar.
pub(crate) const SPACE: char = special_key_char(14);
/// The key Menu.
pub(crate) const MENU: char = special_key_char(15);
/// The key Print Screen.
pub(crate) const PRINT_SCREEN: char = special_key_char(16);

/// The highest function key a binding may name, `f12`.
pub(crate) const MAX_FUNCTION_KEY: u8 = 12;

/// Function key `number`, of 1 to [`MAX_FUNCTION_KEY`]; kept at the end of
/// the reserved run.
pub(crate) fn function_key(number: u8) -> char {
    assert!(
        (1..=MAX_FUNCTION_KEY).contains(&number),
        "function keys are f1 to f12"
    );
    special_key_char(254 - MAX_FUNCTION_KEY + number)
}

/// The keys that have a name, and their names, as `bind --key-names` lists
/// them; `-` and `,` are named because the notation uses them.
pub(crate) const KEY_NAMES: &[(char, &wstr)] = &[
    ('-', L!("minus")),
    (',', L!("comma")),
    (BACKSPACE, L!("backspace")),
    (DELETE, L!("delete")),
    (ESCAPE, L!("escape")),
    (ENTER, L!("enter")),
    (UP, L!("up")),
    (DOWN, L!("down")),
    (LEFT, L!("left")),
    (RIGHT, L!("right")),
    (PAGE_UP, L!("pageup")),
    (PAGE_DOWN, L!("pagedown")),
    (HOME, L!("home")),
    (END, L!("end")),
    (INSERT, L!("insert")),
    (TAB, L!("tab")),
    (SPACE, L!("space")),
    (MENU, L!("menu")),
    (PRINT_SCREEN, L!("printscreen")),
];

/// The modifiers held with a key, as the kitty keyboard protocol reports
/// them and a binding names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the four modifiers are independent, each held or not, as the protocol's bits are"
)]
pub struct Modifiers {
    /// Control, `ctrl-`.
    pub ctrl: bool,
    /// Alt, `alt-`.
    pub alt: bool,
    /// Shift, `shift-`.
    pub shift: bool,
    /// Super, `super-`.
    pub sup: bool,
}

impl Modifiers {
    /// No modifier held.
    const fn new() -> Self {
        Modifiers {
            ctrl: false,
            alt: false,
            shift: false,
            sup: false,
        }
    }

    /// Control alone, for the tests.
    #[cfg(test)]
    pub(crate) const CTRL: Self = {
        let mut modifiers = Self::new();
        modifiers.ctrl = true;
        modifiers
    };

    /// Alt alone.
    pub(crate) const ALT: Self = {
        let mut modifiers = Self::new();
        modifiers.alt = true;
        modifiers
    };

    /// Shift alone.
    pub(crate) const SHIFT: Self = {
        let mut modifiers = Self::new();
        modifiers.shift = true;
        modifiers
    };

    /// Whether any modifier is held.
    #[must_use]
    pub(crate) fn is_some(self) -> bool {
        self != Self::new()
    }

    /// Whether no modifier is held.
    #[must_use]
    pub(crate) fn is_none(self) -> bool {
        self == Self::new()
    }
}

/// A position on the terminal's screen, from its top left corner and not
/// from the prompt's, both from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ViewportPosition {
    /// The column.
    pub x: usize,
    /// The line.
    pub y: usize,
}

impl FloggableDebug for ViewportPosition {}

/// A key and the modifiers held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    /// The modifiers.
    pub modifiers: Modifiers,
    /// The character, or a named key's reserved character.
    pub codepoint: char,
}

impl Key {
    /// The key `codepoint` with `modifiers`.
    #[must_use]
    pub(crate) const fn new(modifiers: Modifiers, codepoint: char) -> Self {
        Self {
            modifiers,
            codepoint,
        }
    }

    /// The key `codepoint` without a modifier, as it is.
    #[must_use]
    pub(crate) fn from_raw(codepoint: char) -> Self {
        Self::new(Modifiers::default(), codepoint)
    }

    /// The key a character of the terminal's input stands for: a control
    /// character as the key it is typed with.
    #[must_use]
    pub(crate) fn from_single_char(character: char) -> Self {
        u8::try_from(character).map_or(Key::from_raw(character), Key::from_single_byte)
    }

    /// The key a byte of the terminal's input stands for: a control
    /// character as the key it is typed with.
    #[must_use]
    pub(crate) fn from_single_byte(byte: u8) -> Self {
        canonicalize_control_char(byte).unwrap_or(Key::from_raw(char::from(byte)))
    }
}

/// `codepoint` with control held.
#[must_use]
pub(crate) const fn ctrl(codepoint: char) -> Key {
    let mut modifiers = Modifiers::new();
    modifiers.ctrl = true;
    Key::new(modifiers, codepoint)
}

/// `codepoint` with alt held.
#[must_use]
pub(crate) const fn alt(codepoint: char) -> Key {
    let mut modifiers = Modifiers::new();
    modifiers.alt = true;
    Key::new(modifiers, codepoint)
}

/// `codepoint` with shift held.
#[must_use]
pub(crate) const fn shift(codepoint: char) -> Key {
    let mut modifiers = Modifiers::new();
    modifiers.shift = true;
    Key::new(modifiers, codepoint)
}

/// The key a control character of the terminal's input stands for, `None`
/// for a byte that is none: Enter, Tab, Escape, Backspace (the terminal's
/// erase character) and Delete by name, the rest as control and the key it
/// is typed with.
#[must_use]
pub(crate) fn canonicalize_control_char(byte: u8) -> Option<Key> {
    let codepoint = canonicalize_keyed_control_char(char::from(byte));
    if u32::from(codepoint) > 255 {
        return Some(Key::from_raw(codepoint));
    }
    (byte < b' ').then(|| ctrl(canonicalize_unkeyed_control_char(byte)))
}

/// `character` as the named key it stands for, where it stands for one
/// that has a key of its own: carriage return Enter, tab Tab, space Space,
/// the terminal's erase character Backspace, DEL (where it is not the
/// erase character) Delete, ESC Escape.
#[must_use]
pub(crate) fn canonicalize_keyed_control_char(character: char) -> char {
    let erase = get_terminal_mode_on_startup().map(|mode| mode.c_cc[libc::VERASE]);
    keyed_control_char(character, erase)
}

/// `character` as the named key it stands for, the terminal's erase
/// character being `erase`.
fn keyed_control_char(character: char, erase: Option<u8>) -> char {
    match character {
        '\r' => ENTER,
        '\t' => TAB,
        ' ' => SPACE,
        _ if erase.is_some_and(|erase| character == char::from(erase)) => BACKSPACE,
        '\x7f' => DELETE,
        '\x1b' => ESCAPE,
        _ => character,
    }
}

/// The key control character `byte` (below 32) is typed with, control
/// held: NUL as the space (terminals send it for ctrl-space, ctrl-2 and
/// ctrl-backtick), a letter in lower case (shift is not held), a symbol as
/// it is traditionally shown (`ctrl-[` to `ctrl-_`).
#[must_use]
pub(crate) fn canonicalize_unkeyed_control_char(byte: u8) -> char {
    match byte {
        0 => SPACE,
        1..=26 => char::from(byte - 1 + b'a'),
        _ => {
            assert!(byte < b' ', "a control character is below 32");
            char::from(byte - 1 + b'A')
        }
    }
}

/// The key a character stands for alone: a control character as control
/// and the key it is typed with, a named one by its name; ESC kept as it
/// is, which [`canonicalize_raw_escapes`] reads with the key after it.
fn canonical_raw(character: char) -> Key {
    if character == '\x1b' {
        return Key::from_raw(character);
    }
    let codepoint = canonicalize_keyed_control_char(character);
    match u8::try_from(codepoint) {
        Ok(byte) if byte < b' ' => ctrl(canonicalize_unkeyed_control_char(byte)),
        _ => Key::from_raw(codepoint),
    }
}

/// `key` in its canonical form; refused where a control character is
/// named with control held besides (`ctrl-\x01`), which names no key.
pub(crate) fn canonicalize_key(key: Key) -> Result<Key, WString> {
    let raw = canonical_raw(key.codepoint);
    if raw.modifiers.ctrl && key.modifiers.ctrl {
        return Err(sprintf!(
            "Cannot add control modifier to control character '%s'",
            Key::new(key.modifiers, raw.codepoint)
        ));
    }
    Ok(Key::new(
        Modifiers {
            ctrl: key.modifiers.ctrl || raw.modifiers.ctrl,
            ..key.modifiers
        },
        raw.codepoint,
    ))
}

/// What separates the keys of a sequence in a binding's notation.
pub(crate) const KEY_SEPARATOR: char = ',';

/// `key_name` with what does not print escaped, for a message.
fn escape_nonprintables(key_name: &wstr) -> WString {
    escape_string(
        key_name,
        EscapeStringStyle::Script(EscapeFlags {
            no_printables: true,
            no_quoted: true,
            ..Default::default()
        }),
    )
}

/// Whether `value` is a binding in the legacy notation, its characters the
/// keys, rather than key names separated by commas: one that starts with a
/// control character (several keys, or one sent as an escape sequence),
/// or one of two or three characters without `-` or `,` that is no key
/// name and no function key's.
fn is_legacy_notation(value: &wstr) -> bool {
    let characters = value.as_char_slice();
    characters[0] < ' '
        || ((2..=3).contains(&value.len())
            && !value.contains('-')
            && !value.contains(KEY_SEPARATOR)
            && !KEY_NAMES.iter().any(|(_codepoint, name)| name == value)
            && characters[0] != 'F'
            && (characters[0] != 'f' || !characters[1].is_ascii_digit()))
}

/// Reads one key name of the notation: modifiers before `-`, then a named
/// key, a function key or one character.
fn parse_key(full_key_name: &wstr) -> Result<Key, WString> {
    if full_key_name == "-" {
        return Ok(Key::from_raw('-'));
    }
    let (modifier_names, key_name) = match full_key_name
        .as_char_slice()
        .iter()
        .rposition(|&c| c == '-')
    {
        Some(position) => (
            Some(&full_key_name[..position]),
            &full_key_name[position + 1..],
        ),
        None => (None, full_key_name),
    };
    let mut modifiers = Modifiers::default();
    for modifier in modifier_names
        .into_iter()
        .flat_map(|names| names.split('-'))
    {
        match modifier.to_string().as_str() {
            "ctrl" => modifiers.ctrl = true,
            "alt" => modifiers.alt = true,
            "shift" => modifiers.shift = true,
            "super" => modifiers.sup = true,
            _ => {
                return Err(sprintf!(
                    "unknown modifier '%s' in '%s'",
                    modifier,
                    escape_nonprintables(full_key_name)
                ));
            }
        }
    }
    let named = KEY_NAMES
        .iter()
        .find_map(|(codepoint, name)| (name == key_name).then_some(*codepoint));
    if let Some(codepoint) = named.or_else(|| (key_name.len() == 1).then(|| key_name.char_at(0))) {
        return canonicalize_key(Key::new(modifiers, codepoint));
    }
    match key_name.strip_prefix('f') {
        Some(number) if key_name.len() <= 3 => {
            let function = fish_wcstoul(number)
                .ok()
                .and_then(|number| u8::try_from(number).ok())
                .filter(|number| (1..=MAX_FUNCTION_KEY).contains(number))
                .ok_or_else(|| {
                    sprintf!(
                        "only f1 through f%d are supported, not 'f%s'",
                        MAX_FUNCTION_KEY,
                        number,
                    )
                })?;
            Ok(Key::new(modifiers, function_key(function)))
        }
        _ => Err(sprintf!(
            "cannot parse key '%s'",
            escape_nonprintables(full_key_name)
        )),
    }
}

/// Reads a binding's key sequence as `bind` is given it: key names
/// separated by commas (`ctrl-x,ctrl-e`), a single character, or the
/// legacy notation of characters ([`is_legacy_notation`]); `\e` followed by
/// a key reads as that key with alt.
pub(crate) fn parse_keys(value: &wstr) -> Result<Vec<Key>, WString> {
    if value.is_empty() {
        return Ok(vec![]);
    }
    let keys = if value.len() == 1 || is_legacy_notation(value) {
        // A single character is itself, a comma or minus too.
        value.chars().map(canonical_raw).collect()
    } else {
        value
            .split(KEY_SEPARATOR)
            .map(parse_key)
            .collect::<Result<Vec<Key>, WString>>()?
    };
    Ok(canonicalize_raw_escapes(keys))
}

/// `keys` with each ESC read as historical bindings mean it: with the key
/// after it, as that key with alt (`\ek` is `alt-k`, `\e\e` `alt-escape`);
/// an ESC before a key that has alt already, or at the end, as the key
/// Escape.
#[must_use]
pub(crate) fn canonicalize_raw_escapes(keys: Vec<Key>) -> Vec<Key> {
    if !keys.iter().any(|key| key.codepoint == '\x1b') {
        return keys;
    }
    let mut canonical = vec![];
    let mut had_literal_escape = false;
    for mut key in keys {
        if had_literal_escape {
            had_literal_escape = false;
            if key.modifiers.alt {
                canonical.push(Key::from_raw(ESCAPE));
            } else {
                key.modifiers.alt = true;
                if key.codepoint == '\x1b' {
                    key.codepoint = ESCAPE;
                }
            }
        } else if key.codepoint == '\x1b' {
            had_literal_escape = true;
            continue;
        }
        canonical.push(key);
    }
    if had_literal_escape {
        canonical.push(Key::from_raw(ESCAPE));
    }
    canonical
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        WString::from(*self).fmt(f)
    }
}

impl atomos_aosh_printf::ToArg<'static> for Key {
    fn to_arg(self) -> atomos_aosh_printf::Arg<'static> {
        atomos_aosh_printf::Arg::WString(self.into())
    }
}

/// A key in the notation `bind` reads: the modifiers (`super-`, `ctrl-`,
/// `alt-`, `shift-`), then the key's name, `f1` to `f12`, or the
/// character as [`char_to_symbol`] shows it.
impl From<Key> for WString {
    fn from(key: Key) -> Self {
        let function_keys = function_key(1)..=function_key(MAX_FUNCTION_KEY);
        let name = KEY_NAMES
            .iter()
            .find_map(|&(codepoint, name)| (codepoint == key.codepoint).then(|| name.to_owned()))
            .or_else(|| {
                function_keys.contains(&key.codepoint).then(|| {
                    sprintf!(
                        "f%d",
                        u32::from(key.codepoint) - u32::from(function_key(1)) + 1
                    )
                })
            });
        let mut result =
            name.unwrap_or_else(|| char_to_symbol(key.codepoint, key.modifiers.is_none()));
        for (held, prefix) in [
            (key.modifiers.shift, L!("shift-")),
            (key.modifiers.alt, L!("alt-")),
            (key.modifiers.ctrl, L!("ctrl-")),
            (key.modifiers.sup, L!("super-")),
        ] {
            if held {
                result.insert_utfstr(0, prefix);
            }
        }
        result
    }
}

/// Whether `character` must be escaped where a `bind` command names it:
/// the language's special characters, `~` and `#` at a token's start, and
/// `?` where it still globs.
fn must_escape(is_first_in_token: bool, character: char) -> bool {
    "[]()<>{}*\\$;&|'\"".contains(character)
        || (is_first_in_token && "~#".contains(character))
        || (character == '?' && !feature_test(FeatureFlag::QuestionMarkNoGlob))
}

/// `character` as the Shell shows it, escaped so that a `bind` command
/// reads it back: a control character as `\t`, `\r`, `\e` or `\xHH`, a
/// special character after a backslash, a byte the Shell keeps for input
/// that is no UTF-8 as `\xHH`, a key of the private use area that the kitty
/// protocol leaves unnamed as `\uXXXX`, a printing character as it is, any
/// other as `\uXXXX` or `\UXXXXXX`.
#[must_use]
pub(crate) fn char_to_symbol(character: char, is_first_in_token: bool) -> WString {
    let mut buffer = WString::new();
    match u8::try_from(character) {
        Ok(b'\t') => buffer.push_str("\\t"),
        Ok(b'\r') => buffer.push_str("\\r"),
        Ok(b'\x1b') => buffer.push_str("\\e"),
        Ok(byte @ (0..=b' ' | b'\x7f')) => sprintf!(=> &mut buffer, "\\x%02x", byte),
        Ok(byte @ 0..=0x7f) if must_escape(is_first_in_token, character) => {
            sprintf!(=> &mut buffer, "\\%c", char::from(byte));
        }
        Ok(0..=0x7f) => buffer.push(character),
        _ => {
            if let Some(byte) = decode_byte_from_char(character) {
                sprintf!(=> &mut buffer, "\\x%02x", byte);
            } else if ('\u{e000}'..='\u{f8ff}').contains(&character) {
                // A key the kitty protocol defines and we leave unnamed
                // (sw.kovidgoyal.net/kitty/keyboard-protocol, functional
                // key definitions).
                sprintf!(=> &mut buffer, "\\u%04X", u32::from(character));
            } else if fish_wcwidth(character).is_some_and(|width| width != 0) {
                buffer.push(character);
            } else if character <= '\u{FFFF}' {
                sprintf!(=> &mut buffer, "\\u%04X", u32::from(character));
            } else {
                sprintf!(=> &mut buffer, "\\U%06X", u32::from(character));
            }
        }
    }
    buffer
}

#[cfg(test)]
mod tests {
    use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
    use rand::RngExt as _;

    use crate::key::{
        self, BACKSPACE, DELETE, ENTER, ESCAPE, KEY_NAMES, Key, MAX_FUNCTION_KEY, Modifiers, SPACE,
        TAB, alt, canonicalize_control_char, canonicalize_key, canonicalize_raw_escapes,
        char_to_symbol, ctrl, function_key, keyed_control_char, parse_keys, shift,
    };
    use crate::prelude::*;
    use crate::tests::prelude::property;

    /// The keys `value` names, or why not.
    fn keys(value: &str) -> Result<Vec<Key>, WString> {
        parse_keys(&WString::from_str(value))
    }

    /// `key` printed, as text.
    fn printed(key: Key) -> String {
        WString::from(key).to_string()
    }

    /// Verifies: REQ-SHELL-109. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_key_name_is_read_as_the_key_it_names() {
        let named = |codepoint| Ok(vec![Key::from_raw(codepoint)]);
        assert_eq!(keys(""), Ok(vec![]));
        assert_eq!(keys("escape"), named(ESCAPE));
        assert_eq!(keys("pagedown"), named(key::PAGE_DOWN));
        assert_eq!(keys("ctrl-a"), Ok(vec![ctrl('a')]));
        assert_eq!(
            keys("super-alt-shift-ctrl-x"),
            Ok(vec![Key::new(
                Modifiers {
                    ctrl: true,
                    alt: true,
                    shift: true,
                    sup: true
                },
                'x'
            )])
        );
        assert_eq!(keys("f1"), named(function_key(1)));
        assert_eq!(
            keys("alt-f12"),
            Ok(vec![alt(function_key(MAX_FUNCTION_KEY))])
        );
        assert_eq!(keys("ctrl-x,ctrl-e"), Ok(vec![ctrl('x'), ctrl('e')]));
        assert_eq!(keys("-"), named('-'));
        assert_eq!(
            keys("x,-"),
            Ok(vec![Key::from_raw('x'), Key::from_raw('-')])
        );
        assert_eq!(keys(","), named(','));
        assert_eq!(
            keys("minus,comma"),
            Ok(vec![Key::from_raw('-'), Key::from_raw(',')])
        );
        assert_eq!(
            keys("alt--"),
            Err(L!("unknown modifier '' in 'alt--'").to_owned())
        );
        assert_eq!(keys("a"), named('a'));
        assert_eq!(keys("space"), named(SPACE));
        assert_eq!(keys(" "), named(SPACE));
    }

    /// Verifies: REQ-SHELL-111. Technique: partition. Oracle: specification.
    #[test]
    fn an_unreadable_key_name_is_refused_naming_what_was_not_read() {
        for (value, why) in [
            ("hyper-x", "unknown modifier 'hyper' in 'hyper-x'"),
            ("f0", "only f1 through f12 are supported, not 'f0'"),
            ("f13", "only f1 through f12 are supported, not 'f13'"),
            ("ctrl-fx", "only f1 through f12 are supported, not 'fx'"),
            ("F1", "cannot parse key 'F1'"),
            ("ctrl-nokey", "cannot parse key 'ctrl-nokey'"),
            ("a,,b", "cannot parse key ''"),
            ("ctrl-\x01x", "cannot parse key 'ctrl-\\cax'"),
            (
                "ctrl-\x01",
                "Cannot add control modifier to control character 'ctrl-a'",
            ),
        ] {
            let refused = keys(value).map_err(|why| why.to_string());
            assert_eq!(refused, Err(why.to_owned()), "{value:?}");
        }
    }

    /// Verifies: REQ-SHELL-113. Technique: partition. Oracle: specification.
    #[test]
    fn a_legacy_binding_is_read_character_by_character_and_escape_then_a_key_as_alt() {
        assert_eq!(keys("\x1b"), Ok(vec![Key::from_raw(ESCAPE)]));
        assert_eq!(keys("\x01"), Ok(vec![ctrl('a')]));
        assert_eq!(keys("\x1bk"), Ok(vec![alt('k')]));
        assert_eq!(keys("\x1b\x1b"), Ok(vec![alt(ESCAPE)]));
        assert_eq!(keys("ab"), Ok(vec![Key::from_raw('a'), Key::from_raw('b')]));
        assert_eq!(keys("\x1b[A"), Ok(vec![alt('['), Key::from_raw('A')]));
        assert_eq!(keys("\x1b\r"), Ok(vec![alt(ENTER)]));
        assert_eq!(keys("\x1f"), Ok(vec![ctrl('_')]));
        assert_eq!(keys("\x00\x1a"), Ok(vec![ctrl(SPACE), ctrl('z')]));
        // An escape before a key with alt held stays the key Escape.
        assert_eq!(
            canonicalize_raw_escapes(vec![Key::from_raw('\x1b'), alt('x'), Key::from_raw('\x1b')]),
            vec![Key::from_raw(ESCAPE), alt('x'), Key::from_raw(ESCAPE)]
        );
        // Names of two or three characters are names, not legacy keys.
        assert_eq!(keys("up"), Ok(vec![Key::from_raw(key::UP)]));
        assert_eq!(keys("f2"), Ok(vec![Key::from_raw(function_key(2))]));
    }

    /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
    #[test]
    fn a_control_character_of_the_input_is_the_key_it_is_typed_with() {
        assert_eq!(canonicalize_control_char(b'\r'), Some(Key::from_raw(ENTER)));
        assert_eq!(canonicalize_control_char(b'\t'), Some(Key::from_raw(TAB)));
        assert_eq!(
            canonicalize_control_char(b'\x1b'),
            Some(Key::from_raw(ESCAPE))
        );
        assert_eq!(canonicalize_control_char(b' '), Some(Key::from_raw(SPACE)));
        assert_eq!(canonicalize_control_char(0x7f), Some(Key::from_raw(DELETE)));
        assert_eq!(canonicalize_control_char(0), Some(ctrl(SPACE)));
        assert_eq!(canonicalize_control_char(0x03), Some(ctrl('c')));
        assert_eq!(canonicalize_control_char(0x1d), Some(ctrl(']')));
        assert_eq!(canonicalize_control_char(b'a'), None);
        assert_eq!(Key::from_single_char('q'), Key::from_raw('q'));
        assert_eq!(Key::from_single_char('\x15'), ctrl('u'));
        assert_eq!(Key::from_single_char('\u{4e2d}'), Key::from_raw('\u{4e2d}'));
        // The terminal's erase character is Backspace, before DEL is Delete.
        assert_eq!(keyed_control_char('\x7f', Some(0x7f)), BACKSPACE);
        assert_eq!(keyed_control_char('\x08', Some(0x08)), BACKSPACE);
        assert_eq!(keyed_control_char('\x7f', Some(0x08)), DELETE);
        assert_eq!(keyed_control_char('x', None), 'x');
    }

    /// Verifies: REQ-SHELL-109. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_is_printed_in_the_notation_bind_reads() {
        assert_eq!(printed(ctrl('a')), "ctrl-a");
        assert_eq!(printed(shift(TAB)), "shift-tab");
        assert_eq!(
            printed(Key::new(
                Modifiers {
                    sup: true,
                    alt: true,
                    ..Modifiers::default()
                },
                'x'
            )),
            "super-alt-x"
        );
        assert_eq!(printed(Key::from_raw(function_key(7))), "f7");
        assert_eq!(printed(Key::from_raw('-')), "minus");
        assert_eq!(printed(Key::from_raw('$')), "\\$");
        assert_eq!(printed(Key::from_raw('#')), "\\#");
        assert_eq!(printed(alt('#')), "alt-#");
        assert_eq!(format!("{}", ctrl('e')), "ctrl-e");
        for (character, symbol) in [
            ('\t', "\\t"),
            ('\r', "\\r"),
            ('\x1b', "\\e"),
            ('\x01', "\\x01"),
            ('\x7f', "\\x7f"),
            ('a', "a"),
            ('\u{e000}', "\\uE000"),
            ('\u{4e2d}', "\u{4e2d}"),
            ('\u{0301}', "\\u0301"),
            ('\u{e0001}', "\\U0E0001"),
        ] {
            assert_eq!(
                char_to_symbol(character, true).to_string(),
                symbol,
                "{character:?}"
            );
        }
        let encoded_byte = atomos_aosh_widestring::encode_byte_to_char(0xfe);
        assert_eq!(char_to_symbol(encoded_byte, true).to_string(), "\\xfe");
    }

    /// Verifies: REQ-SHELL-109. Technique: property. Oracle: relation.
    #[test]
    fn a_printed_key_reads_back_as_the_same_key() {
        let printable: Vec<char> = ('!'..='~')
            .chain([
                '\u{e9}',
                '\u{df}',
                '\u{446}',
                '\u{4e2d}',
                '\u{1f600}',
                '\u{e000}',
            ])
            .collect();
        property(
            "a_printed_key_reads_back_as_the_same_key",
            |random| {
                let codepoint = match random.random_range(0..3) {
                    0 => KEY_NAMES[random.random_range(0..KEY_NAMES.len())].0,
                    1 => function_key(random.random_range(1..=MAX_FUNCTION_KEY)),
                    _ => printable[random.random_range(0..printable.len())],
                };
                let modifiers = Modifiers {
                    ctrl: random.random(),
                    alt: random.random(),
                    shift: random.random(),
                    sup: random.random(),
                };
                canonicalize_key(Key::new(modifiers, codepoint))
                    .expect("a printable key is canonical")
            },
            |&key| {
                let name = WString::from(key);
                let unescaped =
                    unescape_string(&name, UnescapeStringStyle::Script(UnescapeFlags::default()));
                let read = unescaped.as_deref().map(parse_keys);
                let verdict = (read == Some(Ok(vec![key]))).then_some(());
                verdict.ok_or(format!("{name} read as {read:?}"))
            },
        );
    }
}
