// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys the compositor keeps for itself, with GNOME's defaults: what
//! Mutter's `keybindings.c` and gnome-settings-daemon bind, as
//! `org.gnome.desktop.wm.keybindings`, `org.gnome.mutter.wayland` and the
//! media keys' `logout` set them.
//!
//! | Keys | Action | GNOME's key |
//! |---|---|---|
//! | Alt+Tab, Super+Tab | switch between applications | `switch-applications` |
//! | Alt+`Above_Tab`, Super+`Above_Tab` | switch between one application's windows | `switch-group` |
//! | Alt+Escape | raise the next window at once | `cycle-windows` |
//! | Ctrl+Alt+F1 to F12 | switch to that virtual terminal | `switch-to-session-1` to `-12` |
//!
//! Each with Shift goes the other way. A binding is named by the key's
//! symbol at its first level, and `Above_Tab` by the key above Tab, whatever
//! its symbol in the layout, as Mutter resolves it.
//!
//! Ctrl+Alt+Delete is no binding: GNOME's `logout` asks first, with a
//! countdown, and ending the session at once loses every unsaved document
//! to a habitual chord. It stays unbound until the session has a dialog that
//! asks (`docs/desktop/ports/compositor.md`); until then it reaches the
//! client with the focus, as any other key.

use xkbcommon::xkb::{self, Keysym};

use super::keyboard::Held;

/// The kernel's number of the key above Tab (`KEY_GRAVE`): GNOME's
/// `Above_Tab`.
pub const ABOVE_TAB: u32 = 41;

/// What a binding does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Switches between applications, most recently used first.
    SwitchApplications {
        /// Whether towards the least recently used.
        backward: bool,
    },
    /// Switches between the windows of the focused application.
    SwitchGroup {
        /// Whether towards the least recently used.
        backward: bool,
    },
    /// Raises and focuses the next window at once, with no switcher.
    CycleWindows {
        /// Whether towards the least recently used.
        backward: bool,
    },
    /// Switches to the virtual terminal of this number.
    SwitchToTerminal(u32),
}

/// The binding the key `code`, whose symbol at its first level is
/// `symbol`, makes with the modifiers `held`, where it makes one.
#[must_use]
pub fn binding(code: u32, symbol: Keysym, held: Held) -> Option<Action> {
    let raw = symbol.raw();
    let backward = held.shift;
    let switching = (held.alt || held.logo) && !held.control;
    if switching && raw == xkb::keysyms::KEY_Tab {
        return Some(Action::SwitchApplications { backward });
    }
    if switching && code == ABOVE_TAB {
        return Some(Action::SwitchGroup { backward });
    }
    if held.alt && !held.control && !held.logo && raw == xkb::keysyms::KEY_Escape {
        return Some(Action::CycleWindows { backward });
    }
    if held.control
        && held.alt
        && !held.logo
        && (xkb::keysyms::KEY_F1..=xkb::keysyms::KEY_F12).contains(&raw)
    {
        return Some(Action::SwitchToTerminal(raw - xkb::keysyms::KEY_F1 + 1));
    }
    None
}

#[cfg(test)]
mod tests {
    use xkbcommon::xkb::{self, Keysym};

    use super::{ABOVE_TAB, Action, binding};
    use crate::input::keyboard::Held;

    const ALT: Held = Held {
        shift: false,
        control: false,
        alt: true,
        logo: false,
    };

    fn symbol(raw: u32) -> Keysym {
        Keysym::from(raw)
    }

    #[test]
    fn alt_or_super_with_tab_switches_applications_and_shift_goes_back() {
        let tab = symbol(xkb::keysyms::KEY_Tab);
        assert_eq!(
            binding(15, tab, ALT),
            Some(Action::SwitchApplications { backward: false })
        );
        let shifted_logo = Held {
            shift: true,
            logo: true,
            ..Held::default()
        };
        assert_eq!(
            binding(15, tab, shifted_logo),
            Some(Action::SwitchApplications { backward: true })
        );
        assert_eq!(binding(15, tab, Held::default()), None);
        // Ctrl+Alt+Tab is GNOME's switch-panels, which is no binding here.
        let control_alt = Held {
            control: true,
            ..ALT
        };
        assert_eq!(binding(15, tab, control_alt), None);
    }

    #[test]
    fn the_key_above_tab_switches_one_application_s_windows_whatever_it_types() {
        let dead = symbol(xkb::keysyms::KEY_dead_circumflex);
        assert_eq!(
            binding(ABOVE_TAB, dead, ALT),
            Some(Action::SwitchGroup { backward: false })
        );
        assert_eq!(binding(ABOVE_TAB, dead, Held::default()), None);
    }

    #[test]
    fn alt_escape_cycles_windows_at_once() {
        let escape = symbol(xkb::keysyms::KEY_Escape);
        assert_eq!(
            binding(1, escape, ALT),
            Some(Action::CycleWindows { backward: false })
        );
        let shifted = Held { shift: true, ..ALT };
        assert_eq!(
            binding(1, escape, shifted),
            Some(Action::CycleWindows { backward: true })
        );
        let logo = Held { logo: true, ..ALT };
        assert_eq!(binding(1, escape, logo), None);
    }

    #[test]
    fn control_alt_with_a_function_key_switches_terminals_and_delete_is_no_binding() {
        let control_alt = Held {
            control: true,
            ..ALT
        };
        assert_eq!(
            binding(59, symbol(xkb::keysyms::KEY_F1), control_alt),
            Some(Action::SwitchToTerminal(1))
        );
        assert_eq!(
            binding(88, symbol(xkb::keysyms::KEY_F12), control_alt),
            Some(Action::SwitchToTerminal(12))
        );
        assert_eq!(binding(59, symbol(xkb::keysyms::KEY_F1), ALT), None);
        let delete = symbol(xkb::keysyms::KEY_Delete);
        assert_eq!(binding(111, delete, control_alt), None);
        let logo = Held {
            logo: true,
            ..control_alt
        };
        assert_eq!(binding(59, symbol(xkb::keysyms::KEY_F1), logo), None);
        assert_eq!(binding(30, symbol(xkb::keysyms::KEY_a), control_alt), None);
    }
}
