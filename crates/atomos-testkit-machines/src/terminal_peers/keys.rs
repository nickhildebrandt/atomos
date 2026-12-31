// SPDX-License-Identifier: Apache-2.0

//! What is typed at each peer: the keys, each with every combination of
//! the modifiers a person holds, the modes a program sets before, and the
//! queries a program asks -- each named as a recording's row names it.
//!
//! A key is named by its codes as the kernel's `input-event-codes.h`
//! numbers them (Linux 6.12), the codes a virtual keyboard sends.

/// A key typed: its name in a row, and its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Key {
    /// Its name in a row: lower-case words joined by `-`.
    pub name: &'static str,
    /// `KEY_*`.
    pub code: u16,
    /// Whether it is one of the keypad's, typed once with Num Lock off and
    /// once with it on.
    pub keypad: bool,
}

/// A key of the main block or the editing keys.
const fn key(name: &'static str, code: u16) -> Key {
    Key {
        name,
        code,
        keypad: false,
    }
}

/// A key of the keypad.
const fn keypad(name: &'static str, code: u16) -> Key {
    Key {
        name,
        code,
        keypad: true,
    }
}

/// `KEY_Z`: the sentinel typed after every key, whose `z` says that the
/// key's bytes have all come. No key typed is it.
pub(super) const SENTINEL: u16 = 44;

/// `KEY_NUMLOCK`.
pub(super) const NUM_LOCK: u16 = 69;

/// `KEY_LEFTSHIFT`, `KEY_LEFTALT` and `KEY_LEFTCTRL`, in the order a row
/// names them.
pub(super) const MODIFIERS: [(&str, u16); 3] = [("shift", 42), ("alt", 56), ("control", 29)];

/// Every key typed, in the order of the rows.
pub(super) const KEYS: [Key; 55] = [
    key("escape", 1),
    key("enter", 28),
    key("tab", 15),
    key("backspace", 14),
    key("space", 57),
    key("insert", 110),
    key("delete", 111),
    key("home", 102),
    key("end", 107),
    key("page-up", 104),
    key("page-down", 109),
    key("up", 103),
    key("down", 108),
    key("left", 105),
    key("right", 106),
    key("f1", 59),
    key("f2", 60),
    key("f3", 61),
    key("f4", 62),
    key("f5", 63),
    key("f6", 64),
    key("f7", 65),
    key("f8", 66),
    key("f9", 67),
    key("f10", 68),
    key("f11", 87),
    key("f12", 88),
    key("a", 30),
    key("j", 36),
    key("o", 24),
    key("p", 25),
    key("left-bracket", 26),
    key("right-bracket", 27),
    key("1", 2),
    key("minus", 12),
    key("semicolon", 39),
    key("slash", 53),
    key("backslash", 43),
    keypad("keypad-0", 82),
    keypad("keypad-1", 79),
    keypad("keypad-2", 80),
    keypad("keypad-3", 81),
    keypad("keypad-4", 75),
    keypad("keypad-5", 76),
    keypad("keypad-6", 77),
    keypad("keypad-7", 71),
    keypad("keypad-8", 72),
    keypad("keypad-9", 73),
    keypad("keypad-decimal", 83),
    keypad("keypad-divide", 98),
    keypad("keypad-multiply", 55),
    keypad("keypad-subtract", 74),
    keypad("keypad-add", 78),
    keypad("keypad-enter", 96),
    keypad("keypad-equal", 117),
];

/// The modifiers held, as bits of [`MODIFIERS`]' order: every combination,
/// none first.
pub(super) const COMBINATIONS: [u8; 8] = [0b000, 0b001, 0b010, 0b100, 0b011, 0b101, 0b110, 0b111];

/// A row's name of `key` typed with `held`, the bits of [`COMBINATIONS`],
/// Num Lock on where `num_lock`: `num-lock+shift+control+keypad-5`.
pub(super) fn input(key: &Key, held: u8, num_lock: bool) -> String {
    let mut words: Vec<&str> = Vec::new();
    if num_lock {
        words.push("num-lock");
    }
    for (bit, (name, _)) in MODIFIERS.iter().enumerate() {
        if held & (1 << bit) != 0 {
            words.push(name);
        }
    }
    words.push(key.name);
    words.join("+")
}

/// A mode a program sets before it reads keys: its name in a row, what
/// sets it, and what takes it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mode {
    /// Its name in a row.
    pub name: &'static str,
    /// What the program writes to set it.
    pub set: &'static [u8],
    /// What the program writes to take it back.
    pub reset: &'static [u8],
}

/// The keys as a terminal sends them unasked.
pub(super) const NORMAL: Mode = Mode {
    name: "normal",
    set: b"",
    reset: b"",
};

/// The modes keys are typed in, [`NORMAL`] first.
pub(super) const KEY_MODES: [Mode; 4] = [
    NORMAL,
    // DECCKM: the cursor keys in their application form.
    Mode {
        name: "cursor-application",
        set: b"\x1b[?1h",
        reset: b"\x1b[?1l",
    },
    // DECKPAM: the keypad in its application form.
    Mode {
        name: "keypad-application",
        set: b"\x1b=",
        reset: b"\x1b>",
    },
    // kitty's keyboard protocol, its flag 1 pushed: escape codes
    // disambiguated. Its query after the push is answered by a terminal
    // that holds it, and the answer is the recording's header's.
    Mode {
        name: "kitty-disambiguate",
        set: b"\x1b[>1u",
        reset: b"\x1b[<u",
    },
];

/// Bracketed paste.
pub(super) const PASTE: Mode = Mode {
    name: "paste",
    set: b"\x1b[?2004h",
    reset: b"\x1b[?2004l",
};

/// The mouse reported while a button is held, in SGR's form.
pub(super) const MOUSE: Mode = Mode {
    name: "mouse-sgr",
    set: b"\x1b[?1002h\x1b[?1006h",
    reset: b"\x1b[?1006l\x1b[?1002l",
};

/// Focus reported.
pub(super) const FOCUS: Mode = Mode {
    name: "focus",
    set: b"\x1b[?1004h",
    reset: b"\x1b[?1004l",
};

/// The text pasted: a line feed, a tab and text beyond ASCII inside it.
pub const PASTED: &str = "pasted\ttext\nline two: \u{e9}t\u{e9} \u{2014} \u{1f600}";

/// The status report a program asks after anything else, whose answer,
/// `CSI 0 n`, every peer gives: what came before it is the answer to
/// what was asked, all of it.
pub(super) const STATUS: &[u8] = b"\x1b[5n";

/// The answer to [`STATUS`].
pub(super) const STATUS_ANSWER: &[u8] = b"\x1b[0n";

/// The queries asked, each by its name in a row, and atomos-tui's round,
/// which asks them in one write and ends with the primary device
/// attributes, which close it.
pub(super) const QUERIES: [(&str, &[u8]); 9] = [
    ("primary-attributes", b"\x1b[c"),
    ("mode-2026", b"\x1b[?2026$p"),
    ("mode-1004", b"\x1b[?1004$p"),
    ("mode-1006", b"\x1b[?1006$p"),
    ("mode-2004", b"\x1b[?2004$p"),
    ("keyboard-flags", b"\x1b[?u"),
    ("background", b"\x1b]11;?\x1b\\"),
    ("cursor-position", b"\x1b[6n"),
    ("round", b"\x1b[?2026$p\x1b[?u\x1b]11;?\x1b\\\x1b[c"),
];

#[cfg(test)]
mod tests {
    use super::{COMBINATIONS, KEYS, MODIFIERS, SENTINEL, input, keypad};

    #[test]
    fn no_key_typed_is_the_sentinel_and_each_is_named_once() {
        let mut names: Vec<&str> = KEYS.iter().map(|key| key.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), KEYS.len());
        assert!(KEYS.iter().all(|key| key.code != SENTINEL));
    }

    #[test]
    fn a_row_names_num_lock_then_the_modifiers_in_their_order_then_the_key() {
        assert_eq!(
            input(&keypad("keypad-5", 76), 0b101, true),
            "num-lock+shift+control+keypad-5"
        );
        assert_eq!(input(&KEYS[0], 0, false), "escape");
        assert_eq!(MODIFIERS.len(), 3);
        let mut seen = COMBINATIONS.to_vec();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 8);
    }
}
