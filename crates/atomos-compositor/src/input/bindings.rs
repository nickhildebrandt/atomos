// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/core/keybindings.c`; read in behaviour, GNOME's defaults kept and
//! Control+Alt+Delete bound to nothing.
//!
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
//! | Super+Up | maximise | `maximize` |
//! | Super+Down, Alt+F5 | float again | `unmaximize` |
//! | Alt+F10 | maximise, or float again | `toggle-maximized` |
//! | Super+Left, Super+Right | tile to that half, or float again | `toggle-tiled-left`, `-right` |
//! | Super+H | minimise | `minimize` |
//! | Alt+F4 | close | `close` |
//! | Super+Page Up, Super+Alt+Left, Ctrl+Alt+Left | the workspace to the left | `switch-to-workspace-left` |
//! | Super+Page Down, Super+Alt+Right, Ctrl+Alt+Right | the workspace to the right | `switch-to-workspace-right` |
//! | Super+Home, Super+End | the first workspace, the last | `switch-to-workspace-1`, `-last` |
//! | each of these with Shift | move the window there, and follow it | `move-to-workspace-*` |
//! | Super+L | lock the screen | `screensaver` (the media keys') |
//!
//! The switchers' keys with Shift go the other way. The Super key pressed
//! and let go alone opens or leaves the activities overview (`overlay-key`);
//! that is read by the input, not here, as no binding is a modifier alone. A binding is named by the key's
//! symbol at its first level, and `Above_Tab` by the key above Tab, whatever
//! its symbol in the layout, as Mutter resolves it.
//!
//! A kiosk keeps none of these ([`Keys::Kiosk`]): every key reaches the
//! program it shows, but the administrator's chord where it has one
//! ([`atomos_kiosk_options::Chord`]), which switches to the console of the
//! machine's login prompt. A greeter keeps the virtual terminals' alone
//! ([`Keys::Greeter`]), as gnome-shell's login screen (its `LOGIN_SCREEN`
//! action mode): no window of the desktop's is there to switch, move or
//! close, and every other key reaches the greeter.
//!
//! Ctrl+Alt+Delete is no binding: GNOME's `logout` asks first, with a
//! countdown, and ending the session at once loses every unsaved document
//! to a habitual chord. It stays unbound until the session has a dialog that
//! asks (`docs/desktop/ports/compositor.md`); until then it reaches the
//! client with the focus, as any other key.

use atomos_kiosk_options::Chord;
use xkbcommon::xkb::{self, Keysym};

use super::keyboard::Held;
use crate::desktop::Side;
use crate::kiosk::{ADMINISTRATOR_CONSOLE, pressed};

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
    /// Locks the screen: the session's own lock (`session::locking`).
    Lock,
    /// Acts on the focused window.
    Window(WindowAction),
    /// Shows a workspace; with `carry`, the focused window is moved there
    /// first.
    Workspace {
        /// Which.
        to: WorkspaceTarget,
        /// Whether the focused window goes along.
        carry: bool,
    },
}

/// What a binding does to the focused window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowAction {
    /// Maximises it.
    Maximise,
    /// Floats it again.
    Unmaximise,
    /// Maximises it, or floats it again.
    ToggleMaximised,
    /// Tiles it to a half, or floats it again where it is tiled there.
    ToggleTiled(Side),
    /// Minimises it.
    Minimise,
    /// Asks its client to close it.
    Close,
}

/// A workspace a key goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceTarget {
    /// The one to the left of the one shown.
    Left,
    /// The one to the right.
    Right,
    /// The first.
    First,
    /// The last, the empty one.
    Last,
}

/// Which keys the compositor keeps for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Keys {
    /// GNOME's ([`binding`]), and the Super key alone for the overview:
    /// the desktop's.
    #[default]
    Desktop,
    /// None but the administrator's chord, where there is one: a kiosk's
    /// ([`kiosk_binding`]).
    Kiosk(Option<Chord>),
    /// The virtual terminals' alone: a greeter's ([`greeter_binding`]).
    Greeter,
}

/// The binding a greeter makes of the key `code`, whose symbol at its first
/// level is `symbol`, with the modifiers `held`: the switch to a virtual
/// terminal, and nothing else.
#[must_use]
pub fn greeter_binding(code: u32, symbol: Keysym, held: Held) -> Option<Action> {
    binding(code, symbol, held).filter(|action| matches!(action, Action::SwitchToTerminal(_)))
}

/// The binding a kiosk makes of the key whose symbol at its first level is
/// `symbol`, with the modifiers `held`: the switch to the administrator's
/// console for its `administrator` chord, and nothing else.
#[must_use]
pub fn kiosk_binding(administrator: Option<Chord>, symbol: Keysym, held: Held) -> Option<Action> {
    administrator
        .filter(|chord| pressed(*chord, symbol, held))
        .map(|_| Action::SwitchToTerminal(ADMINISTRATOR_CONSOLE))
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
    let super_alone = held.logo && !held.alt && !held.control && !held.shift;
    if super_alone && raw == xkb::keysyms::KEY_l {
        return Some(Action::Lock);
    }
    window_binding(raw, held).or_else(|| workspace_binding(raw, held))
}

/// The bindings on the focused window.
fn window_binding(raw: u32, held: Held) -> Option<Action> {
    let super_alone = held.logo && !held.alt && !held.control && !held.shift;
    let alt_alone = held.alt && !held.logo && !held.control && !held.shift;
    let action = match raw {
        xkb::keysyms::KEY_Up if super_alone => WindowAction::Maximise,
        xkb::keysyms::KEY_Down if super_alone => WindowAction::Unmaximise,
        xkb::keysyms::KEY_F5 if alt_alone => WindowAction::Unmaximise,
        xkb::keysyms::KEY_F10 if alt_alone => WindowAction::ToggleMaximised,
        xkb::keysyms::KEY_Left if super_alone => WindowAction::ToggleTiled(Side::Left),
        xkb::keysyms::KEY_Right if super_alone => WindowAction::ToggleTiled(Side::Right),
        xkb::keysyms::KEY_h if super_alone => WindowAction::Minimise,
        xkb::keysyms::KEY_F4 if alt_alone => WindowAction::Close,
        _ => return None,
    };
    Some(Action::Window(action))
}

/// The bindings on the workspaces, with Shift carrying the focused window.
fn workspace_binding(raw: u32, held: Held) -> Option<Action> {
    let carry = held.shift;
    let super_only = held.logo && !held.alt && !held.control;
    let super_alt = held.logo && held.alt && !held.control;
    let control_alt = held.control && held.alt && !held.logo;
    let to = match raw {
        xkb::keysyms::KEY_Page_Up if super_only => WorkspaceTarget::Left,
        xkb::keysyms::KEY_Page_Down if super_only => WorkspaceTarget::Right,
        xkb::keysyms::KEY_Left if super_alt || control_alt => WorkspaceTarget::Left,
        xkb::keysyms::KEY_Right if super_alt || control_alt => WorkspaceTarget::Right,
        xkb::keysyms::KEY_Home if super_only => WorkspaceTarget::First,
        xkb::keysyms::KEY_End if super_only => WorkspaceTarget::Last,
        _ => return None,
    };
    Some(Action::Workspace { to, carry })
}

#[cfg(test)]
mod tests {
    use atomos_kiosk_options::Chord;
    use xkbcommon::xkb::{self, Keysym};

    use super::{
        ABOVE_TAB, Action, WindowAction, WorkspaceTarget, binding, greeter_binding, kiosk_binding,
    };
    use crate::desktop::Side;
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

    const SUPER: Held = Held {
        shift: false,
        control: false,
        alt: false,
        logo: true,
    };

    #[test]
    fn super_with_the_arrows_maximises_floats_and_tiles() {
        let key = |raw| binding(0, symbol(raw), SUPER);
        assert_eq!(
            key(xkb::keysyms::KEY_Up),
            Some(Action::Window(WindowAction::Maximise))
        );
        assert_eq!(
            key(xkb::keysyms::KEY_Down),
            Some(Action::Window(WindowAction::Unmaximise))
        );
        assert_eq!(
            key(xkb::keysyms::KEY_Left),
            Some(Action::Window(WindowAction::ToggleTiled(Side::Left)))
        );
        assert_eq!(
            key(xkb::keysyms::KEY_Right),
            Some(Action::Window(WindowAction::ToggleTiled(Side::Right)))
        );
        assert_eq!(
            key(xkb::keysyms::KEY_h),
            Some(Action::Window(WindowAction::Minimise))
        );
        let alt = |raw| binding(0, symbol(raw), ALT);
        assert_eq!(
            alt(xkb::keysyms::KEY_F4),
            Some(Action::Window(WindowAction::Close))
        );
        assert_eq!(
            alt(xkb::keysyms::KEY_F5),
            Some(Action::Window(WindowAction::Unmaximise))
        );
        assert_eq!(
            alt(xkb::keysyms::KEY_F10),
            Some(Action::Window(WindowAction::ToggleMaximised))
        );
        // Arrows alone, and Super with Control, are the clients'.
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Up), Held::default()),
            None
        );
        let control = Held {
            control: true,
            ..SUPER
        };
        assert_eq!(binding(0, symbol(xkb::keysyms::KEY_Up), control), None);
        assert_eq!(binding(0, symbol(xkb::keysyms::KEY_a), SUPER), None);
    }

    /// Verifies: R22.36. Technique: partition. Oracle: specification.
    ///
    /// Super+L locks, as gnome-settings-daemon's `screensaver` key binds
    /// it; L with any other modifier, or alone, is the client's.
    #[test]
    fn super_l_locks_the_screen() {
        let l = symbol(xkb::keysyms::KEY_l);
        assert_eq!(binding(38, l, SUPER), Some(Action::Lock));
        for held in [
            Held::default(),
            ALT,
            Held {
                shift: true,
                ..SUPER
            },
            Held {
                control: true,
                ..SUPER
            },
            Held { alt: true, ..SUPER },
        ] {
            assert_eq!(binding(38, l, held), None, "{held:?}");
        }
    }

    #[test]
    fn the_workspace_keys_show_one_and_with_shift_carry_the_window() {
        let workspace = |to, carry| Some(Action::Workspace { to, carry });
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Page_Up), SUPER),
            workspace(WorkspaceTarget::Left, false)
        );
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Page_Down), SUPER),
            workspace(WorkspaceTarget::Right, false)
        );
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Home), SUPER),
            workspace(WorkspaceTarget::First, false)
        );
        let shifted = Held {
            shift: true,
            ..SUPER
        };
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_End), shifted),
            workspace(WorkspaceTarget::Last, true)
        );
        let control_alt = Held {
            control: true,
            ..ALT
        };
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Left), control_alt),
            workspace(WorkspaceTarget::Left, false)
        );
        let super_alt = Held { alt: true, ..SUPER };
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Right), super_alt),
            workspace(WorkspaceTarget::Right, false)
        );
        // Shift with Super and the arrows carries the window too.
        let shifted_super_alt = Held {
            shift: true,
            ..super_alt
        };
        assert_eq!(
            binding(0, symbol(xkb::keysyms::KEY_Left), shifted_super_alt),
            workspace(WorkspaceTarget::Left, true)
        );
        assert_eq!(binding(0, symbol(xkb::keysyms::KEY_Page_Up), ALT), None);
    }

    #[test]
    fn a_kiosk_binds_its_administrator_s_chord_and_nothing_else() {
        let control_alt = Held {
            control: true,
            ..ALT
        };
        let chord = Chord::read("Ctrl+Alt+F12").ok();
        assert_eq!(
            kiosk_binding(chord, symbol(xkb::keysyms::KEY_F12), control_alt),
            Some(Action::SwitchToTerminal(2))
        );
        // GNOME's own keys are none of a kiosk's: each would leave it.
        for (raw, held) in [
            (xkb::keysyms::KEY_F2, control_alt),
            (xkb::keysyms::KEY_F10, ALT),
            (xkb::keysyms::KEY_Tab, ALT),
            (xkb::keysyms::KEY_F4, ALT),
            (xkb::keysyms::KEY_Escape, ALT),
        ] {
            assert!(
                binding(0, symbol(raw), held).is_some(),
                "{raw:#x} binds on a desktop"
            );
            assert_eq!(kiosk_binding(chord, symbol(raw), held), None, "{raw:#x}");
        }
        // Without a chord, not even that one.
        assert_eq!(
            kiosk_binding(None, symbol(xkb::keysyms::KEY_F12), control_alt),
            None
        );
    }

    #[test]
    fn a_greeter_binds_the_virtual_terminals_and_nothing_else() {
        // Partition: the virtual terminals' keys, GNOME's other keys, and a
        // key that is none; the breaker of a greeter's keys: nothing of a
        // desktop's window or workspace is bound.
        let control_alt = Held {
            control: true,
            ..ALT
        };
        assert_eq!(
            greeter_binding(59, symbol(xkb::keysyms::KEY_F1), control_alt),
            Some(Action::SwitchToTerminal(1))
        );
        assert_eq!(
            greeter_binding(88, symbol(xkb::keysyms::KEY_F12), control_alt),
            Some(Action::SwitchToTerminal(12))
        );
        for (code, raw, held) in [
            (0, xkb::keysyms::KEY_Tab, ALT),
            (ABOVE_TAB, xkb::keysyms::KEY_grave, ALT),
            (0, xkb::keysyms::KEY_Escape, ALT),
            (0, xkb::keysyms::KEY_F4, ALT),
            (0, xkb::keysyms::KEY_Up, SUPER),
            (0, xkb::keysyms::KEY_Page_Up, SUPER),
            (0, xkb::keysyms::KEY_Right, control_alt),
        ] {
            assert!(
                binding(code, symbol(raw), held).is_some(),
                "{raw:#x} binds on a desktop"
            );
            assert_eq!(greeter_binding(code, symbol(raw), held), None, "{raw:#x}");
        }
        assert_eq!(
            greeter_binding(30, symbol(xkb::keysyms::KEY_a), control_alt),
            None
        );
    }
}
