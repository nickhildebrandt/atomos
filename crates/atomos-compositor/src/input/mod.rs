// SPDX-License-Identifier: GPL-3.0-or-later

//! Input: keys, pointer motion, buttons and scrolling, from whatever reads
//! the devices -- libinput on a seat ([`libinput`]), or a test -- to the
//! desktop and its clients: the part of Mutter's `MetaSeatNative`,
//! `meta_display_handle_event` and its key bindings that decides what an
//! event is for.
//!
//! A key goes through XKB first ([`keyboard`]), so that the modifiers are
//! known; then the switcher has it while it chooses ([`switcher`]); then a
//! binding of the compositor's may take it ([`bindings`]); and what none
//! of them took goes to the client with the keyboard's focus. A key whose
//! press the compositor took never reaches a client, nor does its release:
//! the client never saw it go down. The Super key pressed and let go with
//! no other key or button between opens or leaves the activities overview,
//! as Mutter's `overlay-key` does; it reaches the client too, as a
//! modifier. While the overview shows with no component of the shell's to
//! take the keyboard, Escape leaves it.

pub mod bindings;
pub mod capabilities;
pub mod keyboard;
pub mod layout;
pub mod libinput;
pub mod switcher;

use std::fmt::Debug;
use std::io;
use std::os::fd::OwnedFd;

use atomos_journal::Priority;
use atomos_wayland::seat::AxisFrame;
use wayland_server::Resource as _;
use wayland_server::backend::ObjectId;
use xkbcommon::xkb;

use crate::desktop::{Desktop, Mode, Workspaces};
use bindings::{ABOVE_TAB, Action, WindowAction, WorkspaceTarget, binding};
use keyboard::{Keyboard, Leds};
use switcher::{Switcher, applications, group};

/// One event of the devices, its time in microseconds of
/// `CLOCK_MONOTONIC`, as libinput counts it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event {
    /// A key pressed or released: its code as the kernel numbers it.
    Key {
        /// When.
        time_us: i64,
        /// The key, `KEY_A` 30.
        code: u32,
        /// Whether it went down.
        pressed: bool,
    },
    /// The pointer moved by this much: a mouse's or a touchpad's motion,
    /// accelerated.
    Motion {
        /// When.
        time_us: i64,
        /// Rightwards, in logical pixels.
        dx: f64,
        /// Downwards, in logical pixels.
        dy: f64,
    },
    /// The pointer moved to this point of the output: a tablet's or a
    /// virtual machine's pointer.
    Position {
        /// When.
        time_us: i64,
        /// From the left, in logical pixels.
        x: f64,
        /// From the top, in logical pixels.
        y: f64,
    },
    /// A button pressed or released: its code as the kernel numbers it.
    Button {
        /// When.
        time_us: i64,
        /// The button, `BTN_LEFT` 0x110.
        button: u32,
        /// Whether it went down.
        pressed: bool,
    },
    /// A frame of scrolling.
    Scroll {
        /// When.
        time_us: i64,
        /// Its axes.
        axes: AxisFrame,
    },
}

/// What the session itself is asked to do by a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Switch to the virtual terminal of this number.
    SwitchToTerminal(u32),
}

/// Why the seat's devices could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// libinput refused the seat.
    #[error("libinput could not take the seat {0}")]
    Seat(String),
    /// libinput's events could not be read.
    #[error("libinput's events could not be read")]
    Read(#[source] io::Error),
}

/// What reads the seat's input devices: libinput
/// ([`libinput::Context`]), or a test's own.
///
/// What a call of the reader's own brings waits in a queue of its own,
/// which its descriptor does not signal: libinput's is readable only for
/// what the kernel brings. Such are the devices found when the seat is
/// taken, the release of every key and button still held when the devices
/// are let go ([`Devices::suspend`]), and the devices found again
/// ([`Devices::resume`]). The session reads the queue after each of these
/// calls, as Mutter dispatches libinput after it suspends and resumes it:
/// so a device is set before its first gesture is read, and a client hears
/// the releases before it hears the keyboard leave.
pub trait Devices: Debug {
    /// Every event that waits, on an output of `width` by `height`, which
    /// an absolute pointer's position is counted on.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read.
    fn events(&mut self, width: u32, height: u32) -> Result<Vec<Event>, Error>;

    /// Lets every device go: the session left the front.
    fn suspend(&mut self);

    /// Takes the devices again: the session is in front again.
    ///
    /// # Errors
    ///
    /// When the seat cannot be taken again.
    fn resume(&mut self) -> Result<(), Error>;

    /// Lights `leds` on every keyboard, and on those found later.
    fn set_leds(&mut self, leds: Leds);

    /// A descriptor that is readable when the devices brought something.
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    fn descriptor(&self) -> Result<OwnedFd, io::Error>;

    /// The lines said since the last call, taken: the devices found, and
    /// those that could not be opened.
    fn take_said(&mut self) -> Vec<(Priority, String)>;
}

/// What the switcher switches between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    Applications,
    Group,
}

/// A switch going on: what is chosen among, and the choice.
#[derive(Debug)]
struct Switching {
    over: Over,
    switcher: Switcher<ObjectId>,
}

/// The kernel's numbers of the Super keys (`KEY_LEFTMETA`,
/// `KEY_RIGHTMETA`): GNOME's `overlay-key`.
pub const SUPER_KEYS: [u32; 2] = [125, 126];

/// The state of input: the keyboard as XKB reads it, the switch going on,
/// the keys whose presses the compositor took, and whether a Super key is
/// held with nothing pressed since.
#[derive(Debug)]
pub struct Input {
    keyboard: Keyboard,
    switching: Option<Switching>,
    taken: Vec<u32>,
    overlay: bool,
}

/// Milliseconds of `time_us`, as `wl_keyboard` and `wl_pointer` count
/// them: wrapping round every 49.7 days.
#[must_use]
pub fn milliseconds(time_us: i64) -> u32 {
    u32::try_from((time_us / 1000).rem_euclid(1 << 32)).unwrap_or_default()
}

impl Input {
    /// Input read with `keyboard`.
    #[must_use]
    pub const fn new(keyboard: Keyboard) -> Self {
        Self {
            keyboard,
            switching: None,
            taken: Vec::new(),
            overlay: false,
        }
    }

    /// The keyboard.
    #[must_use]
    pub const fn keyboard(&self) -> &Keyboard {
        &self.keyboard
    }

    /// Whether the switcher is choosing.
    #[must_use]
    pub const fn is_switching(&self) -> bool {
        self.switching.is_some()
    }

    /// Hands `event` to whom it is for, on `desktop`; returns what the
    /// session is asked to do, where a key asks it.
    pub fn handle(&mut self, event: Event, desktop: &mut Desktop) -> Option<Request> {
        match event {
            Event::Key {
                time_us,
                code,
                pressed,
            } => return self.key(milliseconds(time_us), code, pressed, desktop),
            Event::Motion { time_us, dx, dy } => {
                desktop.move_pointer(milliseconds(time_us), dx, dy);
            }
            Event::Position { time_us, x, y } => {
                desktop.place_pointer(milliseconds(time_us), x, y);
            }
            Event::Button {
                time_us,
                button,
                pressed,
            } => {
                self.overlay = false;
                let logo = self.keyboard.held().logo;
                desktop.press(milliseconds(time_us), button, pressed, logo);
            }
            Event::Scroll { time_us, axes } => desktop.scroll(milliseconds(time_us), &axes),
        }
        None
    }

    /// The lights the keyboard's locks ask for.
    #[must_use]
    pub fn leds(&self) -> Leds {
        self.keyboard.leds()
    }

    /// Every key up again, its locks kept, the switch cancelled: the
    /// session's keyboards were taken away, and the releases of keys their
    /// reader did not hand on will not come.
    pub fn lose_keys(&mut self, desktop: &mut Desktop) {
        self.keyboard.reset();
        self.taken.clear();
        self.overlay = false;
        // Forgotten before the switch lets the keyboard go: the client it
        // comes back to is told no key is held.
        desktop.forget_keys();
        desktop.set_modifiers(self.keyboard.modifiers());
        if self.switching.take().is_some() {
            desktop.set_preview(None);
            desktop.set_switcher(None);
            desktop.hold_keyboard(false);
        }
    }

    fn key(
        &mut self,
        time: u32,
        code: u32,
        pressed: bool,
        desktop: &mut Desktop,
    ) -> Option<Request> {
        let symbol = self.keyboard.base_symbol(code);
        let held = self.keyboard.held();
        let locked = desktop.is_locked();
        if locked && self.switching.take().is_some() {
            // The session locked while the switcher chose: the choice is
            // cancelled and the keyboard goes to the lock screen.
            desktop.set_preview(None);
            desktop.hold_keyboard(false);
        }
        let mut request = None;
        let overlay = SUPER_KEYS.contains(&code);
        // Super let go alone opens or leaves the overview, once its client
        // has heard it let go.
        let mut toggle = false;
        if pressed {
            // Super pressed with no modifier held, and no key the
            // compositor took; any other press makes it a chord.
            self.overlay = overlay
                && !held.logo
                && !held.alt
                && !held.control
                && !held.shift
                && self.taken.is_empty();
        } else if overlay && std::mem::take(&mut self.overlay) && self.switching.is_none() {
            toggle = true;
        }
        let taken = if pressed {
            if let Some(switching) = &mut self.switching {
                if Self::choose(switching, symbol, code, held.shift, desktop) {
                    self.switching = None;
                }
                true
            } else if symbol.raw() == xkb::keysyms::KEY_Escape
                && desktop.is_overview_shown()
                && !desktop.has_overview_component()
            {
                desktop.set_overview(false);
                true
            } else if let Some(action) = binding(code, symbol, held)
                // Locked, only the virtual terminals are switched, as
                // GNOME's lock screen action mode allows.
                .filter(|action| !locked || matches!(action, Action::SwitchToTerminal(_)))
            {
                request = self.act(action, desktop);
                true
            } else {
                false
            }
        } else {
            false
        };
        self.keyboard.update(code, pressed);
        if taken {
            self.taken.push(code);
        } else if !pressed && self.taken.contains(&code) {
            self.taken.retain(|other| *other != code);
        } else {
            desktop.key(time, code, pressed);
        }
        desktop.set_modifiers(self.keyboard.modifiers());
        if toggle {
            desktop.toggle_overview();
        }
        let let_go = !pressed && {
            let now = self.keyboard.held();
            !now.alt && !now.logo
        };
        if let_go && let Some(switching) = self.switching.take() {
            // The modifier let go: the choice is made.
            desktop.set_preview(None);
            desktop.set_switcher(None);
            desktop.activate(switching.switcher.chosen());
            desktop.set_overview(false);
            desktop.hold_keyboard(false);
        }
        request
    }

    /// A key pressed while `switching` chooses: on, back, cancelled or
    /// committed; whether the switch ended.
    fn choose(
        switching: &mut Switching,
        symbol: xkb::Keysym,
        code: u32,
        shift: bool,
        desktop: &mut Desktop,
    ) -> bool {
        let raw = symbol.raw();
        let stepping = match switching.over {
            Over::Applications => raw == xkb::keysyms::KEY_Tab,
            Over::Group => code == ABOVE_TAB,
        };
        if stepping || raw == xkb::keysyms::KEY_Right || raw == xkb::keysyms::KEY_Left {
            let backward = shift || raw == xkb::keysyms::KEY_Left;
            switching.switcher.step(backward);
            desktop.set_preview(Some(switching.switcher.chosen().clone()));
            Self::tell_switcher(&switching.switcher, desktop);
            return false;
        }
        let commit = raw == xkb::keysyms::KEY_Return || raw == xkb::keysyms::KEY_space;
        if !commit && raw != xkb::keysyms::KEY_Escape {
            return false;
        }
        desktop.set_preview(None);
        desktop.set_switcher(None);
        if commit {
            desktop.activate(switching.switcher.chosen());
            desktop.set_overview(false);
        }
        desktop.hold_keyboard(false);
        true
    }

    /// Tells the shell's switcher the entries and the choice.
    fn tell_switcher(switcher: &Switcher<ObjectId>, desktop: &mut Desktop) {
        let (entries, chosen) = switcher.entries();
        desktop.set_switcher(Some((entries.to_vec(), chosen)));
    }

    /// Does what the binding `action` says.
    fn act(&mut self, action: Action, desktop: &mut Desktop) -> Option<Request> {
        match action {
            Action::SwitchApplications { backward } => {
                self.start(Over::Applications, backward, desktop);
            }
            Action::SwitchGroup { backward } => self.start(Over::Group, backward, desktop),
            Action::CycleWindows { backward } => {
                let windows = desktop.recent_windows();
                let chosen = if backward {
                    windows.last()
                } else {
                    windows.get(1 % windows.len().max(1))
                };
                if let Some((window, _)) = chosen.cloned() {
                    desktop.activate(&window);
                }
            }
            Action::SwitchToTerminal(terminal) => return Some(Request::SwitchToTerminal(terminal)),
            Action::Workspace { to, carry } => {
                let workspaces = desktop.workspaces();
                let target = workspace_target(workspaces, to);
                if carry && let Some(window) = desktop.active().cloned() {
                    desktop.carry_to_workspace(&window, target);
                } else {
                    desktop.show_workspace(target);
                }
            }
            Action::Window(action) => {
                if let Some(held) = desktop.active_window() {
                    let (window, mode) = (held.toplevel.wl_surface().id(), held.mode);
                    Self::on_window(action, &window, mode, desktop);
                }
            }
        }
        None
    }

    /// Does what `action` says to the focused window `window`, laid out as
    /// `mode`.
    fn on_window(action: WindowAction, window: &ObjectId, mode: Mode, desktop: &mut Desktop) {
        match action {
            WindowAction::Maximise => {
                desktop.set_mode(window, Mode::Maximised);
            }
            WindowAction::Unmaximise => {
                desktop.set_mode(window, Mode::Floating);
            }
            WindowAction::ToggleMaximised => {
                desktop.set_mode(
                    window,
                    if mode == Mode::Maximised {
                        Mode::Floating
                    } else {
                        Mode::Maximised
                    },
                );
            }
            WindowAction::ToggleTiled(side) => {
                desktop.set_mode(
                    window,
                    if mode == Mode::Tiled(side) {
                        Mode::Floating
                    } else {
                        Mode::Tiled(side)
                    },
                );
            }
            WindowAction::Minimise => desktop.minimise(window),
            WindowAction::Close => desktop.close(window),
        }
    }

    /// Starts the switcher over `over`; the keyboard is the compositor's
    /// while it chooses.
    fn start(&mut self, over: Over, backward: bool, desktop: &mut Desktop) {
        let windows = desktop.recent_windows();
        let entries = match over {
            Over::Applications => applications(&windows),
            Over::Group => group(&windows),
        };
        if let Some(switcher) = Switcher::start(entries, backward) {
            desktop.set_preview(Some(switcher.chosen().clone()));
            Self::tell_switcher(&switcher, desktop);
            desktop.hold_keyboard(true);
            self.switching = Some(Switching { over, switcher });
        }
    }
}

/// The number of the workspace `to` names, the workspaces being as they
/// are: left and right stop at the ends.
#[must_use]
pub fn workspace_target(workspaces: Workspaces, to: WorkspaceTarget) -> usize {
    match to {
        WorkspaceTarget::Left => workspaces.active().saturating_sub(1),
        WorkspaceTarget::Right => (workspaces.active() + 1).min(workspaces.last()),
        WorkspaceTarget::First => 0,
        WorkspaceTarget::Last => workspaces.last(),
    }
}

#[cfg(test)]
mod tests {
    use super::milliseconds;

    #[test]
    fn milliseconds_wrap_round_as_the_protocol_s_do() {
        assert_eq!(milliseconds(1_500), 1);
        assert_eq!(milliseconds(4_294_967_296_000), 0);
        assert_eq!(milliseconds(4_294_967_297_999), 1);
        assert_eq!(milliseconds(-1_000), u32::MAX);
    }
}
