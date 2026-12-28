// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header
// `linux/input-event-codes.h` (Linux 6.12).

//! The event codes a tablet's description names: the buttons of a pad and
//! of a tool, and the keys and switches a pad has beside its buttons, each
//! by the kernel's name as `libevdev_event_code_from_code_name` reads it,
//! and the ranges libwacom holds them to.
//!
//! Only the names a description may give are here: every button of the
//! kernel's range a pad's button may be (`BTN_MISC` to `BTN_DIGI`, the
//! numbered, mouse, joystick and gamepad buttons, with their aliases), and
//! the keys and the switch a pad of the release reports beside them. A
//! name outside them is refused where it is read, never passed over.

/// `BTN_MISC`: the first code a pad's button may have.
pub const BUTTON_FIRST: u16 = 0x100;

/// `BTN_DIGI`: the first code past a pad's buttons, where a tool's begin.
pub const BUTTON_END: u16 = 0x140;

/// `BTN_0`: the first numbered button, where the kernel's Wacom driver
/// numbers a pad's buttons from.
pub const BUTTON_0: u16 = 0x100;

/// `BTN_LEFT`: a mouse's first button, and a puck's.
pub const BUTTON_LEFT: u16 = 0x110;

/// `BTN_BASE`: a joystick's base button.
pub const BUTTON_BASE: u16 = 0x126;

/// `BTN_A`: a gamepad's first button (`BTN_SOUTH`).
pub const BUTTON_A: u16 = 0x130;

/// `BTN_STYLUS`: a pen's first button.
pub const STYLUS: u16 = 0x14b;

/// `BTN_STYLUS2`: a pen's second button.
pub const STYLUS_2: u16 = 0x14c;

/// `BTN_STYLUS3`: a pen's third button.
pub const STYLUS_3: u16 = 0x149;

/// The buttons a pad's description may name, by the kernel's name: every
/// name of the range `BTN_MISC` to `BTN_DIGI`, aliases included.
const BUTTONS: &[(&str, u16)] = &[
    ("BTN_MISC", 0x100),
    ("BTN_0", 0x100),
    ("BTN_1", 0x101),
    ("BTN_2", 0x102),
    ("BTN_3", 0x103),
    ("BTN_4", 0x104),
    ("BTN_5", 0x105),
    ("BTN_6", 0x106),
    ("BTN_7", 0x107),
    ("BTN_8", 0x108),
    ("BTN_9", 0x109),
    ("BTN_MOUSE", 0x110),
    ("BTN_LEFT", 0x110),
    ("BTN_RIGHT", 0x111),
    ("BTN_MIDDLE", 0x112),
    ("BTN_SIDE", 0x113),
    ("BTN_EXTRA", 0x114),
    ("BTN_FORWARD", 0x115),
    ("BTN_BACK", 0x116),
    ("BTN_TASK", 0x117),
    ("BTN_JOYSTICK", 0x120),
    ("BTN_TRIGGER", 0x120),
    ("BTN_THUMB", 0x121),
    ("BTN_THUMB2", 0x122),
    ("BTN_TOP", 0x123),
    ("BTN_TOP2", 0x124),
    ("BTN_PINKIE", 0x125),
    ("BTN_BASE", 0x126),
    ("BTN_BASE2", 0x127),
    ("BTN_BASE3", 0x128),
    ("BTN_BASE4", 0x129),
    ("BTN_BASE5", 0x12a),
    ("BTN_BASE6", 0x12b),
    ("BTN_DEAD", 0x12f),
    ("BTN_GAMEPAD", 0x130),
    ("BTN_SOUTH", 0x130),
    ("BTN_A", 0x130),
    ("BTN_EAST", 0x131),
    ("BTN_B", 0x131),
    ("BTN_C", 0x132),
    ("BTN_NORTH", 0x133),
    ("BTN_X", 0x133),
    ("BTN_WEST", 0x134),
    ("BTN_Y", 0x134),
    ("BTN_Z", 0x135),
    ("BTN_TL", 0x136),
    ("BTN_TR", 0x137),
    ("BTN_TL2", 0x138),
    ("BTN_TR2", 0x139),
    ("BTN_SELECT", 0x13a),
    ("BTN_START", 0x13b),
    ("BTN_MODE", 0x13c),
    ("BTN_THUMBL", 0x13d),
    ("BTN_THUMBR", 0x13e),
];

/// The keys a pad reports beside its buttons, by the kernel's name: the
/// three libinput knows a pad's keys by (`pad_init_keys`).
const KEYS: &[(&str, u16)] = &[
    ("KEY_BUTTONCONFIG", 0x240),
    ("KEY_CONTROLPANEL", 0x243),
    ("KEY_ONSCREEN_KEYBOARD", 0x278),
];

/// The switches a pad reports beside its buttons, by the kernel's name.
const SWITCHES: &[(&str, u16)] = &[("SW_MUTE_DEVICE", 0x0e)];

/// The code of the button `name`, where it is one of a pad's.
#[must_use]
pub fn button(name: &str) -> Option<u16> {
    named(BUTTONS, name)
}

/// The code of the key `name`, where it is one a pad reports.
#[must_use]
pub fn key(name: &str) -> Option<u16> {
    named(KEYS, name)
}

/// The code of the switch `name`, where it is one a pad reports.
#[must_use]
pub fn switch(name: &str) -> Option<u16> {
    named(SWITCHES, name)
}

/// The code `table` gives `name`.
fn named(table: &[(&str, u16)], name: &str) -> Option<u16> {
    table
        .iter()
        .find(|(named, _)| *named == name)
        .map(|(_, code)| *code)
}

/// Whether `code` is one a pad's button may have: from `BTN_MISC` to
/// before `BTN_DIGI`, as libwacom holds a description's codes.
#[must_use]
pub const fn is_pad_button(code: u16) -> bool {
    code >= BUTTON_FIRST && code < BUTTON_END
}

/// The number `text` gives in hexadecimal, as libwacom's example writes a
/// code or an identifier: `0x` and one to eight hexadecimal digits.
/// Stricter than libwacom, whose `safe_atoi_base` (`strtol` in base 16)
/// takes blanks before, a sign and no `0x` too: the release writes none of
/// these, and a description that does is refused at its line.
#[must_use]
pub fn hexadecimal(text: &str) -> Option<u32> {
    let digits = text.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::{
        BUTTON_END, BUTTON_FIRST, BUTTONS, button, hexadecimal, is_pad_button, key, switch,
    };

    /// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every name of the
    /// table). Oracle: specification (`linux/input-event-codes.h`: every
    /// name a pad's button may have is of the range libwacom holds it to).
    #[test]
    fn every_button_name_is_of_the_pad_s_range() {
        for (name, code) in BUTTONS {
            assert!(is_pad_button(*code), "{name}");
            assert_eq!(button(name), Some(*code));
        }
        assert!(!is_pad_button(BUTTON_FIRST - 1));
        assert!(!is_pad_button(BUTTON_END));
        assert_eq!(button("BTN_STYLUS"), None);
        assert_eq!(key("KEY_CONTROLPANEL"), Some(0x243));
        assert_eq!(key("KEY_A"), None);
        assert_eq!(switch("SW_MUTE_DEVICE"), Some(0x0e));
        assert_eq!(switch("SW_LID"), None);
    }

    /// Verifies: REQ-COMPOSITOR-12. Technique: boundary (no prefix, no digits,
    /// eight and nine digits, a letter past `f`). Oracle: specification.
    #[test]
    fn a_hexadecimal_number_is_0x_and_one_to_eight_digits() {
        assert_eq!(hexadecimal("0x131"), Some(0x131));
        assert_eq!(hexadecimal("0xFFFFFFFF"), Some(u32::MAX));
        for refused in ["131", "0x", "0x123456789", "0xg", "0x-1", "0x 1"] {
            assert_eq!(hexadecimal(refused), None, "{refused}");
        }
    }
}
