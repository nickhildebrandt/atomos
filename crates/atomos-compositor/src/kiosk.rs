// SPDX-License-Identifier: GPL-3.0-or-later

//! The kiosk: the compositor showing one program and nothing else, what a
//! kiosk machine runs instead of a desktop (roadmap M22.15) -- Weston's
//! kiosk shell and gnome-kiosk play this part elsewhere.
//!
//! What sets a kiosk apart from the desktop, each decided here or where
//! the part is:
//!
//! - **One client at a time.** The compositor serves the program it shows
//!   on [`KIOSK_SOCKET`], where the program's own unit, started after the
//!   compositor's and bound to it, connects; a second connection while the
//!   program is connected is closed at once. The unit starts the program
//!   again when it ends, and the compositor serves it again then.
//! - **Full screen, always.** Every window without a parent fills the
//!   output from its first configure and stays so; a dialog is centred over
//!   its parent at its own size. No request of the client's moves, resizes,
//!   minimises or floats a window (`desktop::window`).
//! - **No way out by keys.** None of GNOME's bindings, no overview, no
//!   window switcher, no virtual terminal switch: every key reaches the
//!   program, but the administrator's chord ([`Chord`]) where the command
//!   line names one, which switches to the console of the machine's login
//!   prompt ([`ADMINISTRATOR_CONSOLE`]).
//! - **A screen that never blanks**, unless the command line says after how
//!   long without input it does ([`Kiosk::blank_after_us`]); the input that
//!   wakes it reaches nobody.

use std::ffi::OsStr;

use atomos_arguments::{FromArgument, Unreadable};
use atomos_kiosk_options::{Chord, LONGEST_BLANK_AFTER_S};
use xkbcommon::xkb::{self, Keysym};

use crate::input::Event;
use crate::input::keyboard::Held;

/// The name a kiosk's compositor listens on in the runtime directory
/// systemd names for its unit (`$RUNTIME_DIRECTORY`): the first, as the
/// program's unit names it in `WAYLAND_DISPLAY`.
pub const KIOSK_SOCKET: &str = "wayland-0";

/// The virtual terminal the administrator's chord switches to: the second,
/// where the machine's login prompt is -- the first is the kiosk's.
pub const ADMINISTRATOR_CONSOLE: u32 = 2;

/// What a kiosk's compositor is told by its command line beyond the
/// program it shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kiosk {
    /// The chord that switches to the administrator's console, where one
    /// is named; without it no key leaves the kiosk.
    pub administrator_key: Option<Chord>,
    /// How long the screen waits without input before it blanks, in
    /// microseconds, where it blanks at all.
    pub blank_after_us: Option<i64>,
}

/// Whether the key whose symbol at its first level is `symbol`, pressed
/// with the modifiers `held`, is `chord`: its function key with exactly its
/// modifiers. The chord itself is read by the grammar the configuration
/// reads it by (`atomos_kiosk_options`), so that the compositor takes every chord
/// the configuration accepts and no other: at least two of `Ctrl`, `Alt`,
/// `Shift` and `Super`, in that order, then `F1` to `F12`, joined by `+` --
/// `Ctrl+Alt+F12`. A function key is the same key in every layout, where a
/// letter's symbol is the layout's; and with two modifiers held it is
/// pressed on purpose, not by a hand resting on the keyboard.
#[must_use]
pub fn pressed(chord: Chord, symbol: Keysym, held: Held) -> bool {
    symbol.raw() == xkb::keysyms::KEY_F1 + u32::from(chord.function()) - 1
        && [held.control, held.alt, held.shift, held.logo] == chord.held()
}

/// How long a kiosk's screen stays lit without input before it blanks,
/// as its command line's `--blank-after SECONDS` gives it: whole seconds,
/// 1 to a day ([`LONGEST_BLANK_AFTER_S`]), the bound its configuration's
/// `blank_after` is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlankAfter {
    /// The seconds, 1 to [`LONGEST_BLANK_AFTER_S`].
    seconds: u64,
}

impl BlankAfter {
    /// The time in microseconds, as [`Kiosk::blank_after_us`] counts it.
    #[must_use]
    pub const fn microseconds(self) -> i64 {
        // At most a day: 86,400,000,000 microseconds, far within an i64.
        self.seconds.cast_signed() * 1_000_000
    }
}

/// `--blank-after SECONDS`: decimal digits alone, 1 to a day; anything
/// else refused with the bound.
impl FromArgument for BlankAfter {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        u64::from_argument(word)
            .ok()
            .filter(|seconds| (1..=LONGEST_BLANK_AFTER_S).contains(seconds))
            .map(|seconds| Self { seconds })
            .ok_or_else(|| {
                Unreadable::because(format!(
                    "not a number of seconds from 1 to {LONGEST_BLANK_AFTER_S}"
                ))
            })
    }
}

/// The screen's blanking: when it blanks for want of input, and what the
/// input that wakes it does -- nothing but wake it. The key or the button
/// whose press woke it is let go unheard too: a touch that wakes the screen
/// presses nothing on it. A release that wakes it lets go of what was held
/// since before the screen went dark, and goes on, so that nothing stays
/// held for the client or the compositor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blanking {
    after_us: i64,
    last_input_us: i64,
    blanked: bool,
    /// The keys whose press woke the screen, until they are let go.
    waking_keys: Vec<u32>,
    /// The buttons whose press woke the screen, until they are let go.
    waking_buttons: Vec<u32>,
}

/// What became of an input event, for the screen's blanking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// It goes on to whom it is for.
    Passed,
    /// It woke the screen, and goes no further.
    Woke,
    /// It woke the screen, letting go of what was held since before it
    /// went dark, and goes on to whom it is for.
    WokeLettingGo,
    /// It lets go of what woke the screen, and goes no further.
    Swallowed,
}

impl Blanking {
    /// A screen that blanks once `after_us` passed without input, the last
    /// heard at `now_us`.
    #[must_use]
    pub const fn new(after_us: i64, now_us: i64) -> Self {
        Self {
            after_us,
            last_input_us: now_us,
            blanked: false,
            waking_keys: Vec::new(),
            waking_buttons: Vec::new(),
        }
    }

    /// When the screen blanks, while it shows.
    #[must_use]
    pub const fn deadline(&self) -> Option<i64> {
        if self.blanked {
            None
        } else {
            Some(self.last_input_us.saturating_add(self.after_us))
        }
    }

    /// How long the screen waits without input before it blanks, in whole
    /// seconds.
    #[must_use]
    pub const fn after_s(&self) -> i64 {
        self.after_us / 1_000_000
    }

    /// Whether the screen is blank.
    #[must_use]
    pub const fn is_blanked(&self) -> bool {
        self.blanked
    }

    /// The screen blanked.
    pub const fn blank(&mut self) {
        self.blanked = true;
    }

    /// The screen shows again at `now_us`, input or not -- the session came
    /// back to the front of its seat. Whether it was blank.
    pub const fn show(&mut self, now_us: i64) -> bool {
        self.last_input_us = now_us;
        std::mem::replace(&mut self.blanked, false)
    }

    /// `event` heard at `now_us`: what becomes of it.
    pub fn heard(&mut self, event: &Event, now_us: i64) -> Heard {
        self.last_input_us = now_us;
        if std::mem::replace(&mut self.blanked, false) {
            return match *event {
                Event::Key {
                    code,
                    pressed: true,
                    ..
                } => {
                    self.waking_keys.push(code);
                    Heard::Woke
                }
                Event::Button {
                    button,
                    pressed: true,
                    ..
                } => {
                    self.waking_buttons.push(button);
                    Heard::Woke
                }
                Event::Key { pressed: false, .. } | Event::Button { pressed: false, .. } => {
                    Heard::WokeLettingGo
                }
                _ => Heard::Woke,
            };
        }
        let waking = match *event {
            Event::Key {
                code,
                pressed: false,
                ..
            } => Some((&mut self.waking_keys, code)),
            Event::Button {
                button,
                pressed: false,
                ..
            } => Some((&mut self.waking_buttons, button)),
            _ => None,
        };
        match waking {
            Some((held, code)) if held.contains(&code) => {
                held.retain(|other| *other != code);
                Heard::Swallowed
            }
            _ => Heard::Passed,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_arguments::{FromArgument as _, Unreadable};
    use atomos_kiosk_options::Chord;
    use proptest::prelude::{any, prop, proptest};
    use xkbcommon::xkb::{self, Keysym};

    use super::{BlankAfter, Blanking, Heard, pressed};
    use crate::input::Event;
    use crate::input::keyboard::Held;

    fn chord(written: &str) -> Chord {
        Chord::read(written).expect("a chord")
    }

    #[test]
    fn a_chord_is_pressed_by_its_function_key_with_exactly_its_modifiers() {
        let administrator = chord("Ctrl+Alt+F12");
        let held = Held {
            control: true,
            alt: true,
            ..Held::default()
        };
        let f12 = Keysym::from(xkb::keysyms::KEY_F12);
        assert!(pressed(administrator, f12, held));
        // Exactly its modifiers: one more, or one fewer, is another chord.
        assert!(!pressed(
            administrator,
            f12,
            Held {
                shift: true,
                ..held
            }
        ));
        assert!(!pressed(administrator, f12, Held { alt: false, ..held }));
        assert!(!pressed(
            administrator,
            Keysym::from(xkb::keysyms::KEY_F11),
            held
        ));
        let all = chord("Ctrl+Alt+Shift+Super+F1");
        assert!(pressed(
            all,
            Keysym::from(xkb::keysyms::KEY_F1),
            Held {
                shift: true,
                control: true,
                alt: true,
                logo: true,
            }
        ));
    }

    /// Verifies: REQ-ARG-6. Technique: boundary -- 0, 1, a day and a
    /// second past it --, partition -- a sign, a fraction, nothing, a
    /// word, a number past `u64`. Oracle: specification (whole seconds, 1
    /// to `LONGEST_BLANK_AFTER_S`, in microseconds).
    #[test]
    fn the_time_before_the_screen_blanks_is_whole_seconds_up_to_a_day() {
        let read = |word: &str| BlankAfter::from_argument(OsStr::new(word));
        let microseconds = |word: &str| read(word).map(BlankAfter::microseconds);
        assert_eq!(microseconds("1"), Ok(1_000_000));
        assert_eq!(microseconds("600"), Ok(600_000_000));
        assert_eq!(microseconds("86400"), Ok(86_400_000_000));
        for refused in [
            "0",
            "86401",
            "-5",
            "+5",
            "1.5",
            "",
            "ten",
            "18446744073709551616",
        ] {
            assert_eq!(
                read(refused),
                Err(Unreadable::because(
                    "not a number of seconds from 1 to 86400"
                )),
                "{refused}"
            );
        }
    }

    fn key(code: u32, pressed: bool) -> Event {
        Event::Key {
            time_us: 0,
            code,
            pressed,
        }
    }

    fn button(button: u32, pressed: bool) -> Event {
        Event::Button {
            time_us: 0,
            button,
            pressed,
        }
    }

    #[test]
    fn the_screen_blanks_after_its_time_without_input_and_the_waking_press_reaches_nobody() {
        assert_eq!(Blanking::new(600_000_000, 0).after_s(), 600);
        let mut blanking = Blanking::new(10, 100);
        assert_eq!(blanking.deadline(), Some(110));
        // Input puts the blanking off.
        assert_eq!(blanking.heard(&key(30, true), 105), Heard::Passed);
        assert_eq!(blanking.heard(&key(30, false), 106), Heard::Passed);
        assert_eq!(blanking.deadline(), Some(116));
        blanking.blank();
        assert!(blanking.is_blanked());
        assert_eq!(blanking.deadline(), None);
        // A key wakes it, and neither its press nor its release goes on;
        // another key pressed meanwhile does.
        assert_eq!(blanking.heard(&key(30, true), 200), Heard::Woke);
        assert!(!blanking.is_blanked());
        assert_eq!(blanking.deadline(), Some(210));
        assert_eq!(blanking.heard(&key(31, true), 201), Heard::Passed);
        assert_eq!(blanking.heard(&key(31, false), 202), Heard::Passed);
        assert_eq!(blanking.heard(&key(30, false), 203), Heard::Swallowed);
        // Let go once: a second release of it is the client's again.
        assert_eq!(blanking.heard(&key(30, false), 204), Heard::Passed);
        // A button the same, and a key's release is not a button's.
        blanking.blank();
        assert_eq!(blanking.heard(&button(0x110, true), 300), Heard::Woke);
        assert_eq!(blanking.heard(&key(0x110, false), 301), Heard::Passed);
        assert_eq!(blanking.heard(&button(0x110, false), 302), Heard::Swallowed);
        // Motion wakes it too, and leaves nothing to swallow.
        blanking.blank();
        let motion = Event::Motion {
            time_us: 0,
            dx: 1.0,
            dy: 0.0,
        };
        assert_eq!(blanking.heard(&motion, 400), Heard::Woke);
        assert_eq!(blanking.heard(&motion, 401), Heard::Passed);
        // A release that woke it -- its press came before the blank, held
        // while the screen went dark -- wakes it and goes on, for nothing to
        // stay held; and nothing waits to be let go.
        blanking.blank();
        assert_eq!(blanking.heard(&key(40, false), 500), Heard::WokeLettingGo);
        assert_eq!(blanking.heard(&key(40, false), 501), Heard::Passed);
        blanking.blank();
        assert_eq!(
            blanking.heard(&button(0x111, false), 510),
            Heard::WokeLettingGo
        );
        assert_eq!(blanking.heard(&button(0x111, false), 511), Heard::Passed);
        // Shown again with no input: blank before, not after.
        blanking.blank();
        assert!(blanking.show(600));
        assert!(!blanking.show(601));
        assert_eq!(blanking.deadline(), Some(611));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_chord_is_pressed_by_its_own_key_and_modifiers_and_no_other_key(
            held in prop::array::uniform4(any::<bool>()),
            function in 1_u8..=12,
            other in 1_u8..=12,
        ) {
            if let Some(chord) = Chord::new(held, function) {
                let [control, alt, shift, logo] = held;
                let modifiers = Held { shift, control, alt, logo };
                let key = |number: u8| Keysym::from(xkb::keysyms::KEY_F1 + u32::from(number) - 1);
                assert!(pressed(chord, key(function), modifiers));
                assert_eq!(pressed(chord, key(other), modifiers), other == function);
            }
        }
    }
}
