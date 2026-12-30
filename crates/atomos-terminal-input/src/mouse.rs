// SPDX-License-Identifier: Apache-2.0

//! What the mouse did, as a terminal reports it in xterm's SGR encoding
//! (private mode 1006; ctlseqs, "Mouse Tracking" and "Extended
//! coordinates"): `CSI <` the button value, the column and the row, and `M`
//! for a press, a motion or a wheel's turn, `m` for a release.

use crate::key::Modifiers;

/// One report of the mouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mouse {
    /// What the mouse did.
    pub action: Action,
    /// The cell's column, counted from 0 at the left.
    pub column: u16,
    /// The cell's row, counted from 0 at the top.
    pub row: u16,
    /// The modifiers held: Shift, Alt and Control alone are reported.
    pub modifiers: Modifiers,
}

/// What the mouse did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A button went down.
    Press(Button),
    /// A button came up.
    Release(Button),
    /// The pointer moved to another cell, with a button held or none.
    Motion(Option<Button>),
    /// The wheel turned.
    Scroll(Scroll),
}

/// A button of the mouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// The first, left button.
    Left,
    /// The middle button (the wheel pressed).
    Middle,
    /// The right button.
    Right,
    /// One of the further buttons, by its X11 number, 8 to 11: 8 is
    /// commonly "back", 9 "forward".
    Extra(u8),
}

/// Which way the wheel turned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scroll {
    /// Up, away from the person (X11's button 4).
    Up,
    /// Down (button 5).
    Down,
    /// Left, a wheel tilted (button 6).
    Left,
    /// Right (button 7).
    Right,
}

impl Mouse {
    /// The report an SGR sequence's three numbers and its final byte say:
    /// none where they say nothing a mouse does.
    ///
    /// The button value's low two bits are the button, 3 none; 4, 8 and 16
    /// the modifiers; 32 a motion; 64 the wheel, whose low bits are its
    /// direction; 128 the further buttons from 8 (ctlseqs, "Wheel mice" and
    /// "Other buttons").
    pub(crate) fn reported(value: u32, column: u32, row: u32, released: bool) -> Option<Self> {
        if value > 255 {
            return None;
        }
        let column = u16::try_from(column.checked_sub(1)?).ok()?;
        let row = u16::try_from(row.checked_sub(1)?).ok()?;
        let low = value & 3;
        let motion = value & 32 != 0;
        let action = match value & (64 | 128) {
            0 => {
                let button = match low {
                    0 => Some(Button::Left),
                    1 => Some(Button::Middle),
                    2 => Some(Button::Right),
                    _ => None,
                };
                match (motion, released) {
                    (true, false) => Action::Motion(button),
                    (false, false) => Action::Press(button?),
                    (false, true) => Action::Release(button?),
                    (true, true) => return None,
                }
            }
            64 if !motion && !released => Action::Scroll(match low {
                0 => Scroll::Up,
                1 => Scroll::Down,
                2 => Scroll::Left,
                _ => Scroll::Right,
            }),
            128 => {
                let button = Button::Extra(8 + u8::try_from(low).ok()?);
                match (motion, released) {
                    (true, false) => Action::Motion(Some(button)),
                    (false, false) => Action::Press(button),
                    (false, true) => Action::Release(button),
                    (true, true) => return None,
                }
            }
            _ => return None,
        };
        Some(Self {
            action,
            column,
            row,
            modifiers: Modifiers::from_mouse(value),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, Button, Mouse, Scroll};
    use crate::key::Modifiers;

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification
    /// (xterm's SGR report: `M` a press, `m` a release, its cell counted from
    /// one).
    #[test]
    fn a_press_and_its_release_name_the_button_and_the_cell_from_nought() {
        assert_eq!(
            Mouse::reported(0, 1, 1, false),
            Some(Mouse {
                action: Action::Press(Button::Left),
                column: 0,
                row: 0,
                modifiers: Modifiers::NONE,
            })
        );
        assert_eq!(
            Mouse::reported(2, 80, 24, true),
            Some(Mouse {
                action: Action::Release(Button::Right),
                column: 79,
                row: 23,
                modifiers: Modifiers::NONE,
            })
        );
        assert_eq!(
            Mouse::reported(1 | 4 | 16, 3, 4, false).map(|mouse| (mouse.action, mouse.modifiers)),
            Some((
                Action::Press(Button::Middle),
                Modifiers::SHIFT | Modifiers::CONTROL
            ))
        );
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification (bit
    /// 32 a motion, button 3 none held).
    #[test]
    fn a_motion_names_the_button_held_or_none() {
        assert_eq!(
            Mouse::reported(32, 5, 5, false).map(|mouse| mouse.action),
            Some(Action::Motion(Some(Button::Left)))
        );
        assert_eq!(
            Mouse::reported(0x20 | 0x03 | 0x08, 5, 5, false)
                .map(|mouse| (mouse.action, mouse.modifiers)),
            Some((Action::Motion(None), Modifiers::ALT))
        );
        assert_eq!(
            Mouse::reported(128 | 32 | 1, 5, 5, false).map(|mouse| mouse.action),
            Some(Action::Motion(Some(Button::Extra(9))))
        );
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification (bit
    /// 64 the wheel, buttons 4 to 7 its directions).
    #[test]
    fn the_wheel_turns_in_four_directions() {
        for (value, scroll) in [
            (64, Scroll::Up),
            (65, Scroll::Down),
            (66, Scroll::Left),
            (67, Scroll::Right),
        ] {
            assert_eq!(
                Mouse::reported(value, 1, 1, false).map(|mouse| mouse.action),
                Some(Action::Scroll(scroll))
            );
        }
    }

    /// Verifies: REQ-CLI-289. Technique: partition. Oracle: specification (bit
    /// 128 the buttons from 8).
    #[test]
    fn the_further_buttons_are_counted_from_eight() {
        assert_eq!(
            Mouse::reported(128, 1, 1, false).map(|mouse| mouse.action),
            Some(Action::Press(Button::Extra(8)))
        );
        assert_eq!(
            Mouse::reported(131, 1, 1, true).map(|mouse| mouse.action),
            Some(Action::Release(Button::Extra(11)))
        );
    }

    /// Verifies: REQ-CLI-288. Technique: boundary. Oracle: specification (no
    /// button pressed or released, a motion or the wheel released, both the
    /// wheel's and the further buttons' bit, a value past eight bits, a cell
    /// nought or past 65,536: no mouse's report).
    #[test]
    fn a_report_no_mouse_makes_is_none() {
        // A press or a release of no button.
        assert_eq!(Mouse::reported(3, 1, 1, false), None);
        assert_eq!(Mouse::reported(3, 1, 1, true), None);
        // A motion released, a wheel released or moved.
        assert_eq!(Mouse::reported(32, 1, 1, true), None);
        assert_eq!(Mouse::reported(128 | 32, 1, 1, true), None);
        assert_eq!(Mouse::reported(64, 1, 1, true), None);
        assert_eq!(Mouse::reported(64 | 32, 1, 1, false), None);
        // Both the wheel's and the further buttons' bit.
        assert_eq!(Mouse::reported(192, 1, 1, false), None);
        // A value past the eight bits, a cell 0 or past 65,536.
        assert_eq!(Mouse::reported(256, 1, 1, false), None);
        assert_eq!(Mouse::reported(0, 0, 1, false), None);
        assert_eq!(Mouse::reported(0, 1, 0, false), None);
        assert_eq!(Mouse::reported(0, 65_538, 1, false), None);
        assert_eq!(Mouse::reported(0, 1, 65_538, false), None);
    }
}
