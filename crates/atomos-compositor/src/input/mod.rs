// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/swipeTracker.js`; the fingers of a swipe the desktop takes, and a
//! pinch and a hold never the desktop's.
//!
//! Input: keys, pointer motion, buttons, scrolling and a touchpad's
//! gestures, from whatever reads the devices -- libinput on a seat
//! ([`libinput`]), or a test -- to the desktop and its clients: the part of
//! Mutter's `MetaSeatNative`, `meta_display_handle_event` and its key
//! bindings that decides what an event is for.
//!
//! A key goes through XKB first ([`keyboard`]), so that the modifiers are
//! known; then the switcher has it while it chooses ([`switcher`]); then a
//! binding of the compositor's may take it ([`bindings`]); and what none
//! of them took goes to the client with the keyboard's focus, resolved
//! from the keyboard's state before the key and composed by the seat's one
//! composer ([`composition`]). A key whose press the compositor took never reaches a client, nor does its release:
//! the client never saw it go down. The Super key pressed and let go with
//! no other key or button between opens or leaves the activities overview,
//! as Mutter's `overlay-key` does; it reaches the client too, as a
//! modifier. While the overview shows with no component of the shell's to
//! take the keyboard, Escape leaves it, the arrows and Tab move the
//! highlight among its windows, and Return chooses the one highlighted.
//! A kiosk's input keeps no key but its administrator's chord
//! ([`Keys::Kiosk`]): no overview, no switcher, and no window moved with
//! Super held. A greeter's keeps the virtual terminals' alone
//! ([`Keys::Greeter`]).
//!
//! A touchpad's gesture is decided at its begin, which says how many
//! fingers it has, and keeps that route to its end: a swipe of three
//! fingers or more on the desktop, unlocked, is the desktop's own, as
//! gnome-shell's `TouchpadSwipeGesture` takes it in the modes it allows it
//! in, and reaches no client -- across it moves between the workspaces,
//! along between the desktop and the overview, under the fingers (roadmap
//! M22.7; `desktop::Fingers`) --; every other swipe, every pinch and every
//! hold goes to the surface under the pointer ([`is_desktop_gesture`]).

pub mod bindings;
pub mod capabilities;
pub mod composition;
pub mod gate;
pub mod keyboard;
pub mod layout;
pub mod libinput;
pub mod queue;
pub mod reader;
pub mod repeat;
pub mod switcher;
pub mod tablet;

use std::fmt::Debug;
use std::io;
use std::os::fd::OwnedFd;

use atomos_journal::Said;
use atomos_wayland::seat::{AxisFrame, Gesture, GestureUpdate, RelativeMotion};
use atomos_wayland::tablet::Control;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;
use xkbcommon::xkb;

use crate::desktop::{Desktop, Direction, Fingers, Ground, Mode, SwitcherView, Workspaces};
use bindings::{
    ABOVE_TAB, Action, Keys, WindowAction, WorkspaceTarget, binding, greeter_binding, kiosk_binding,
};
use keyboard::{Keyboard, Leds};
use repeat::Repeating;
use switcher::{Start, Switcher};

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
    /// accelerated, and as the device made it.
    Motion {
        /// When.
        time_us: i64,
        /// Rightwards, in logical pixels.
        dx: f64,
        /// Downwards, in logical pixels.
        dy: f64,
        /// Rightwards, unaccelerated: the device's own counts, which a game
        /// with the pointer locked reads (`zwp_relative_pointer_v1`).
        dx_unaccelerated: f64,
        /// Downwards, unaccelerated.
        dy_unaccelerated: f64,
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
    /// A touchpad's gesture began: fingers put down and held, moved
    /// together or pinched.
    GestureBegin {
        /// When.
        time_us: i64,
        /// Its kind.
        gesture: Gesture,
        /// How many fingers, which stay as many to its end.
        fingers: u32,
    },
    /// The gesture under way moved on.
    GestureUpdate {
        /// When.
        time_us: i64,
        /// Its step.
        update: GestureUpdate,
        /// A swipe's fingers' own motion, as the desktop's swipes read it
        /// (`desktop::Fingers`); none for a pinch.
        fingers: Option<Fingers>,
    },
    /// The gesture under way ended: its fingers lifted, or cancelled where
    /// they did something else instead.
    GestureEnd {
        /// When.
        time_us: i64,
        /// Whether it was cancelled.
        cancelled: bool,
    },
    /// A finger put on a touch screen.
    TouchDown {
        /// When.
        time_us: i64,
        /// Its point's number, unique among the points down on the seat's
        /// touch screens: libinput's seat slot.
        point: i32,
        /// From the left, in logical pixels.
        x: f64,
        /// From the top, in logical pixels.
        y: f64,
    },
    /// A finger on a touch screen moved.
    TouchMotion {
        /// When.
        time_us: i64,
        /// Its point's number.
        point: i32,
        /// From the left, in logical pixels.
        x: f64,
        /// From the top, in logical pixels.
        y: f64,
    },
    /// A finger lifted from a touch screen.
    TouchUp {
        /// When.
        time_us: i64,
        /// Its point's number, free again.
        point: i32,
    },
    /// The end of a frame of a touch screen's: the points' changes read
    /// together.
    TouchFrame {
        /// When.
        time_us: i64,
    },
    /// Every point down on a touch screen cancelled by the device.
    TouchCancel {
        /// When.
        time_us: i64,
    },
    /// Whether the seat has a touch screen: said when the first comes and
    /// when the last goes. A change of the devices, no person's input: it
    /// is never held back, dropped or woken by.
    Touchscreen {
        /// When.
        time_us: i64,
        /// Whether one is there.
        present: bool,
    },
    /// A tablet or a pad unplugged, by the reader's number of it: a change
    /// of the devices, as [`Event::Touchscreen`] is. One plugged is
    /// described apart ([`Devices::take_plugged`]).
    TabletGone {
        /// When.
        time_us: i64,
        /// The reader's number of it.
        device: u32,
    },
    /// A tool first seen over a tablet, by the reader's number of it: a
    /// change of the devices, as [`Event::Touchscreen`] is.
    ToolSeen {
        /// When.
        time_us: i64,
        /// The reader's number of it.
        tool: u32,
        /// What it is.
        seen: tablet::ToolSeen,
    },
    /// A tool's frame: its place and axes, and whether it came, went, or
    /// its tip went down or up.
    Tool {
        /// When.
        time_us: i64,
        /// The reader's number of it.
        tool: u32,
        /// What it read.
        frame: tablet::ToolFrame,
    },
    /// A tool's button pressed or released, by the kernel's code.
    ToolButton {
        /// When.
        time_us: i64,
        /// The reader's number of the tool.
        tool: u32,
        /// The kernel's code, `BTN_STYLUS`.
        button: u32,
        /// Whether pressed.
        pressed: bool,
    },
    /// A pad's button pressed or released, by its number on the pad.
    PadButton {
        /// When.
        time_us: i64,
        /// The reader's number of the pad.
        pad: u32,
        /// Its number on the pad.
        button: u32,
        /// Whether pressed.
        pressed: bool,
    },
    /// A pad's ring, strip or dial moved.
    PadControl {
        /// When.
        time_us: i64,
        /// The reader's number of the pad.
        pad: u32,
        /// Which, and how.
        control: Control,
    },
    /// A group of a pad's controls switched to another mode.
    PadMode {
        /// When.
        time_us: i64,
        /// The reader's number of the pad.
        pad: u32,
        /// The group's place on the pad.
        group: u32,
        /// Its mode now.
        mode: u32,
    },
}

/// The fewest fingers of a swipe the desktop takes for itself:
/// gnome-shell's `GESTURE_FINGER_COUNT` (`js/ui/swipeTracker.js`), below
/// which its `TouchpadSwipeGesture` lets a swipe go to the window.
pub const DESKTOP_SWIPE_FINGERS: u32 = 3;

/// Whether a gesture of the kind `gesture` with `fingers` is the desktop's
/// own, with the keys `keys` kept and the session locked or not: a swipe of
/// [`DESKTOP_SWIPE_FINGERS`] or more on the desktop, unlocked -- the modes
/// gnome-shell's workspace and overview swipes are allowed in. A pinch and
/// a hold are never the desktop's, as gnome-shell takes neither; a kiosk,
/// a greeter and a lock screen have no workspaces to swipe, and their
/// programs have every gesture.
#[must_use]
pub const fn is_desktop_gesture(gesture: Gesture, fingers: u32, keys: Keys, locked: bool) -> bool {
    matches!(gesture, Gesture::Swipe)
        && fingers >= DESKTOP_SWIPE_FINGERS
        && matches!(keys, Keys::Desktop)
        && !locked
}

/// What the session itself is asked to do by a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Switch to the virtual terminal of this number.
    SwitchToTerminal(u32),
    /// Lock the screen.
    Lock,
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
    /// The thread that reads the devices could not be started.
    #[error("the thread that reads the input devices could not be started")]
    Start(#[source] io::Error),
    /// The thread that reads the devices said nothing for this long.
    #[error("the thread that reads the input devices did not answer within {} s", .0.as_secs())]
    Unanswered(std::time::Duration),
    /// The thread that reads the devices ended.
    #[error("the thread that reads the input devices ended")]
    Ended,
}

/// What reads the seat's input devices: libinput on a thread of its own
/// ([`reader::Reader`]), or a test's own.
///
/// What a call of the session's own brings -- the devices found when the
/// seat is taken, the release of every key and button still held when the
/// devices are let go ([`Devices::suspend`]), and the devices found again
/// ([`Devices::resume`]) -- need not make the descriptor readable, as a
/// test's reader's does not. The session reads what waits after each of
/// these calls, as Mutter dispatches libinput after it suspends and resumes it:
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

    /// Whether the descriptor ([`Devices::descriptor`]) is readable now:
    /// the devices brought something since they were last read. One that
    /// cannot be asked says no; the loop reads it once readable all the
    /// same.
    fn brought(&self) -> bool;

    /// The lines said since the last call, taken: the devices found, and
    /// those that could not be opened.
    fn take_said(&mut self) -> Vec<Said>;

    /// The event nodes, `event<N>`, of the devices the session added
    /// since the last call -- libinput's `DEVICE_ADDED`, which it queues
    /// once it made the device, so that every event the device sends from
    /// then on reaches the session --, taken, in the order they were
    /// added: what the session's observer is told
    /// (`crate::observation::Observation::attached`). Their names alone,
    /// nothing of what is typed on them. Not logind's answer to
    /// `TakeDevice`: libinput empties the node it was handed before it
    /// adds the device (`evdev_drain_fd`), so a key sent between the two
    /// is lost -- a driver's Super tapped 2 ms after logind answered, 6 ms
    /// before libinput added the device, never reached the session (the
    /// session road's QEMU run, 2026-12-28).
    fn take_taken(&mut self) -> Vec<String>;

    /// The tablets and pads plugged since the last call, described, taken:
    /// each read with the events that came with it, before them, so that
    /// none of its events is read before it is known.
    fn take_plugged(&mut self) -> Vec<tablet::Plugged>;
}

/// What a key does while the switcher chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitcherKey {
    /// Tab: the next application, back with Shift.
    Application { backward: bool },
    /// The key above Tab: the next window of the application chosen,
    /// back with Shift.
    Window { backward: bool },
    /// Left or Right: among the windows where they are shown, else among
    /// the applications.
    Across { backward: bool },
    /// Down: the chosen application's windows shown.
    ShowWindows,
    /// Up: back to the applications.
    HideWindows,
    /// W or F4 among the windows: the window chosen asked to close.
    CloseWindow,
    /// Q: every window of the application chosen asked to close.
    CloseApplication,
    /// Return, Enter or Space: the choice made.
    Commit,
    /// Escape: the switch cancelled.
    Cancel,
}

/// What the key of `raw`, the kernel's `code`, does while the switcher
/// chooses, Shift held where `shift`, its windows shown where
/// `windows_shown`: gnome-shell's `AppSwitcherPopup._keyPressHandler`.
/// None for a key that does nothing there.
fn switcher_key(raw: u32, code: u32, shift: bool, windows_shown: bool) -> Option<SwitcherKey> {
    use xkb::keysyms;
    if code == ABOVE_TAB {
        return Some(SwitcherKey::Window { backward: shift });
    }
    Some(match raw {
        keysyms::KEY_Tab | keysyms::KEY_ISO_Left_Tab => {
            SwitcherKey::Application { backward: shift }
        }
        keysyms::KEY_Left => SwitcherKey::Across { backward: true },
        keysyms::KEY_Right => SwitcherKey::Across { backward: false },
        keysyms::KEY_Down => SwitcherKey::ShowWindows,
        keysyms::KEY_Up => SwitcherKey::HideWindows,
        keysyms::KEY_w | keysyms::KEY_W | keysyms::KEY_F4 if windows_shown => {
            SwitcherKey::CloseWindow
        }
        keysyms::KEY_q | keysyms::KEY_Q => SwitcherKey::CloseApplication,
        keysyms::KEY_Return | keysyms::KEY_KP_Enter | keysyms::KEY_space => SwitcherKey::Commit,
        keysyms::KEY_Escape => SwitcherKey::Cancel,
        _ => return None,
    })
}

/// What a key does in the overview while no component of the shell's has
/// the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverviewKey {
    /// Escape: the overview is left.
    Leave,
    /// Return: the window highlighted is chosen.
    Choose,
    /// An arrow, or Tab: the highlight moves.
    Move(Direction),
}

/// What the key of `raw` does in the overview, Shift held where `shift`:
/// none for a key that does nothing there.
fn overview_key(raw: u32, shift: bool) -> Option<OverviewKey> {
    Some(match raw {
        xkb::keysyms::KEY_Escape => OverviewKey::Leave,
        xkb::keysyms::KEY_Return | xkb::keysyms::KEY_KP_Enter => OverviewKey::Choose,
        xkb::keysyms::KEY_Left => OverviewKey::Move(Direction::Left),
        xkb::keysyms::KEY_Right => OverviewKey::Move(Direction::Right),
        xkb::keysyms::KEY_Up => OverviewKey::Move(Direction::Up),
        xkb::keysyms::KEY_Down => OverviewKey::Move(Direction::Down),
        xkb::keysyms::KEY_Tab | xkb::keysyms::KEY_ISO_Left_Tab if shift => {
            OverviewKey::Move(Direction::Previous)
        }
        xkb::keysyms::KEY_Tab => OverviewKey::Move(Direction::Next),
        _ => return None,
    })
}

/// The kernel's numbers of the Super keys (`KEY_LEFTMETA`,
/// `KEY_RIGHTMETA`): GNOME's `overlay-key`.
pub const SUPER_KEYS: [u32; 2] = [125, 126];

/// The state of input: the keys the compositor keeps, the keyboard as XKB
/// reads it, the switch going on, the keys whose presses the compositor
/// took, and whether a Super key is held with nothing pressed since.
#[derive(Debug)]
pub struct Input {
    keys: Keys,
    keyboard: Keyboard,
    switching: bool,
    taken: Vec<u32>,
    overlay: bool,
    /// Whether the gesture under way is the desktop's own, from its begin
    /// to its end.
    gesture_taken: bool,
    /// The key the compositor repeats for the focused client, where one is
    /// held ([`repeat`]).
    repeating: Option<Repeating>,
}

/// Milliseconds of `time_us`, as `wl_keyboard` and `wl_pointer` count
/// them: wrapping round every 49.7 days.
#[must_use]
pub fn milliseconds(time_us: i64) -> u32 {
    u32::try_from((time_us / 1000).rem_euclid(1 << 32)).unwrap_or_default()
}

impl Input {
    /// Input read with `keyboard`, keeping the desktop's keys.
    #[must_use]
    pub const fn new(keyboard: Keyboard) -> Self {
        Self {
            keys: Keys::Desktop,
            keyboard,
            switching: false,
            taken: Vec::new(),
            overlay: false,
            gesture_taken: false,
            repeating: None,
        }
    }

    /// Keeps `keys` from here on.
    pub const fn set_keys(&mut self, keys: Keys) {
        self.keys = keys;
    }

    /// The keys it keeps: the desktop's, a kiosk's or a greeter's.
    #[must_use]
    pub const fn keys(&self) -> Keys {
        self.keys
    }

    /// The keyboard.
    #[must_use]
    pub const fn keyboard(&self) -> &Keyboard {
        &self.keyboard
    }

    /// Whether a switch was started and its modifier is still held: the
    /// switcher chooses, or its switch ended on its own, its windows gone,
    /// and letting go of the modifier finishes it.
    #[must_use]
    pub const fn is_switching(&self) -> bool {
        self.switching
    }

    /// Hands `event` to whom it is for, on `desktop`; returns what the
    /// session is asked to do, where a key asks it.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each kind of event the devices bring"
    )]
    pub fn handle(&mut self, event: Event, desktop: &mut Desktop) -> Option<Request> {
        // Every press of the person's, a gesture's begin, a touch and a
        // tool's tip put down or its button or a pad's pressed, is the
        // person acting, whoever it reached -- the compositor's own keys and
        // the overview too: the activation tokens made
        // before are void, and the windows of the last start are awaited no
        // longer.
        if let Event::Key { pressed: true, .. }
        | Event::Button { pressed: true, .. }
        | Event::GestureBegin { .. }
        | Event::TouchDown { .. }
        | Event::ToolButton { pressed: true, .. }
        | Event::PadButton { pressed: true, .. }
        | Event::Tool {
            frame: tablet::ToolFrame {
                tip: Some(true), ..
            },
            ..
        } = event
        {
            desktop.person_acted();
        }
        match event {
            Event::Key {
                time_us,
                code,
                pressed,
            } => return self.key(time_us, code, pressed, desktop),
            Event::Motion {
                time_us,
                dx,
                dy,
                dx_unaccelerated,
                dy_unaccelerated,
            } => desktop.move_pointer(
                milliseconds(time_us),
                RelativeMotion {
                    // libinput's monotonic time, never below zero.
                    time_us: u64::try_from(time_us).unwrap_or_default(),
                    dx,
                    dy,
                    dx_unaccelerated,
                    dy_unaccelerated,
                },
            ),
            Event::Position { time_us, x, y } => {
                desktop.place_pointer(milliseconds(time_us), x, y);
            }
            Event::Button {
                time_us,
                button,
                pressed,
            } => {
                self.overlay = false;
                // Super held moves a window on the desktop alone.
                let logo = self.keyboard.held().logo && self.keys == Keys::Desktop;
                desktop.press(milliseconds(time_us), button, pressed, logo);
            }
            Event::Scroll { time_us, axes } => desktop.scroll(milliseconds(time_us), &axes),
            Event::GestureBegin {
                time_us,
                gesture,
                fingers,
            } => {
                self.gesture_taken =
                    is_desktop_gesture(gesture, fingers, self.keys, desktop.is_locked());
                // The desktop's own reaches no client: it moves between
                // the workspaces, and between the desktop and the overview.
                if self.gesture_taken {
                    desktop.swipe_begin();
                } else {
                    desktop.gesture_begin(milliseconds(time_us), gesture, fingers);
                }
            }
            Event::GestureUpdate {
                time_us,
                update,
                fingers,
            } => {
                if !self.gesture_taken {
                    desktop.gesture_update(milliseconds(time_us), update);
                } else if let Some(fingers) = fingers {
                    desktop.swipe_update(time_us, fingers);
                }
            }
            Event::GestureEnd { time_us, cancelled } => {
                if std::mem::take(&mut self.gesture_taken) {
                    desktop.swipe_end(time_us, cancelled);
                } else {
                    desktop.gesture_end(milliseconds(time_us), cancelled);
                }
            }
            Event::TouchDown {
                time_us,
                point,
                x,
                y,
            } => {
                self.overlay = false;
                desktop.touch_down(milliseconds(time_us), point, x, y);
            }
            Event::TouchMotion {
                time_us,
                point,
                x,
                y,
            } => desktop.touch_motion(
                milliseconds(time_us),
                point,
                x,
                y,
                self.keys == Keys::Desktop,
            ),
            Event::TouchUp { time_us, point } => desktop.touch_up(milliseconds(time_us), point),
            Event::TouchFrame { .. } => desktop.touch_frame(),
            Event::TouchCancel { .. } => desktop.touch_cancel(),
            Event::Touchscreen { present, .. } => desktop.set_touchscreen(present),
            Event::TabletGone { device, .. } => desktop.tablet_gone(device),
            Event::ToolSeen { tool, seen, .. } => desktop.tool_seen(tool, seen),
            Event::Tool {
                time_us,
                tool,
                frame,
            } => {
                if frame.tip == Some(true) {
                    self.overlay = false;
                }
                desktop.tool_frame(milliseconds(time_us), tool, &frame);
            }
            Event::ToolButton {
                time_us,
                tool,
                button,
                pressed,
            } => {
                self.overlay = false;
                desktop.tool_button(milliseconds(time_us), tool, button, pressed);
            }
            Event::PadButton {
                time_us,
                pad,
                button,
                pressed,
            } => desktop.pad_button(milliseconds(time_us), pad, button, pressed),
            Event::PadControl {
                time_us,
                pad,
                control,
            } => desktop.pad_control(milliseconds(time_us), pad, control),
            Event::PadMode {
                time_us,
                pad,
                group,
                mode,
            } => desktop.pad_mode(milliseconds(time_us), pad, group, mode),
        }
        None
    }

    /// The lights the keyboard's locks ask for.
    #[must_use]
    pub fn leds(&self) -> Leds {
        self.keyboard.leds()
    }

    /// When the key held next repeats, in microseconds of
    /// `CLOCK_MONOTONIC`: none where no key repeats.
    #[must_use]
    pub fn repeat_deadline(&self) -> Option<i64> {
        self.repeating.map(|repeating| repeating.due_us)
    }

    /// The key held repeated for the focused client, where its repeat is
    /// due at `now_us`; it stops where the client no longer holds it.
    pub fn repeat(&mut self, now_us: i64, desktop: &mut Desktop) {
        let Some(repeating) = self.repeating.filter(|repeating| repeating.is_due(now_us)) else {
            return;
        };
        self.repeating = desktop
            .key_repeated(milliseconds(repeating.due_us), repeating.code)
            .then(|| repeating.next(now_us));
    }

    /// Every key up again, its locks kept, the switch cancelled: the
    /// session's keyboards were taken away, and the releases of keys their
    /// reader did not hand on will not come.
    pub fn lose_keys(&mut self, desktop: &mut Desktop) {
        self.keyboard.reset();
        self.taken.clear();
        self.repeating = None;
        self.overlay = false;
        // Forgotten before the switch lets the keyboard go: the client it
        // comes back to is told no key is held.
        desktop.forget_keys();
        desktop.set_modifiers(self.keyboard.modifiers());
        self.cancel_switch(desktop);
    }

    /// The switch, if one runs, cancelled: its popup fades without
    /// raising a window, and the keyboard goes back to the client it was
    /// held from.
    fn cancel_switch(&mut self, desktop: &mut Desktop) {
        if std::mem::take(&mut self.switching) {
            let _cancelled = desktop.end_switcher();
            desktop.hold_keyboard(false);
        }
    }

    fn key(
        &mut self,
        time_us: i64,
        code: u32,
        pressed: bool,
        desktop: &mut Desktop,
    ) -> Option<Request> {
        let symbol = self.keyboard.base_symbol(code);
        let held = self.keyboard.held();
        // Locked, or a question of the protected dialog shown: the
        // compositor's own keys are suspended but for the virtual
        // terminals' (roadmap M22.227), and a switch going on is cancelled.
        let locked = desktop.is_locked() || desktop.is_prompting();
        if locked {
            // The session locked, or a question showed, while the switcher
            // chose: the choice is cancelled and the keyboard goes to the
            // lock screen or the question.
            self.cancel_switch(desktop);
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
                && !locked
                && self.keys == Keys::Desktop
                && !held.logo
                && !held.alt
                && !held.control
                && !held.shift
                && self.taken.is_empty();
        } else if overlay && std::mem::take(&mut self.overlay) && !self.switching && !locked {
            // Pressed before the lock or the question, let go after: the
            // overview does not open beneath either.
            toggle = true;
        }
        let taken = pressed
            && if let Some(shown) = desktop.switcher().filter(|_| self.switching) {
                if Self::choose(&shown, symbol, code, held.shift, desktop, time_us) {
                    self.switching = false;
                }
                true
            } else if desktop.is_overview_shown()
                && !locked
                && !desktop.has_overview_component()
                && !held.logo
                && !held.alt
                && !held.control
                && let Some(key) = overview_key(symbol.raw(), held.shift)
            {
                match key {
                    OverviewKey::Leave => desktop.set_overview(false),
                    OverviewKey::Choose => desktop.overview_choose(),
                    OverviewKey::Move(direction) => desktop.overview_navigate(direction),
                }
                true
            } else if let Some(action) = match self.keys {
                Keys::Desktop => binding(code, symbol, held),
                Keys::Kiosk(administrator) => kiosk_binding(administrator, symbol, held),
                Keys::Greeter => greeter_binding(code, symbol, held),
            }
            // Locked, only the virtual terminals are switched, as GNOME's
            // lock screen action mode allows.
            .filter(|action| !locked || matches!(action, Action::SwitchToTerminal(_)))
            {
                request = self.act(action, desktop, time_us);
                true
            } else {
                false
            };
        let resolution = self.keyboard.resolve(code);
        self.keyboard.update(code, pressed);
        if taken {
            self.taken.push(code);
        } else if !pressed && self.taken.contains(&code) {
            self.taken.retain(|other| *other != code);
        } else {
            let to_client = desktop.key(time_us, code, pressed, &resolution);
            self.follow_repeat(time_us, code, pressed, to_client);
        }
        desktop.set_modifiers(self.keyboard.modifiers());
        if toggle {
            desktop.toggle_overview();
        }
        let let_go = !pressed && {
            let now = self.keyboard.held();
            !now.alt && !now.logo
        };
        if let_go && std::mem::take(&mut self.switching) {
            // The modifier let go: the choice is made.
            desktop.commit_switcher();
        }
        request
    }

    /// What repeats after the key `code` went down or up at `time_us`,
    /// told to the focused client's keyboards where `to_client`: a press
    /// told there of a key the keymap repeats repeats in place of any
    /// other; any other press -- a modifier's among them -- and the
    /// release of the key repeating stop it.
    fn follow_repeat(&mut self, time_us: i64, code: u32, pressed: bool, to_client: bool) {
        if pressed {
            self.repeating = (to_client && self.keyboard.repeats(code))
                .then(|| Repeating::pressed(code, time_us));
        } else if self
            .repeating
            .is_some_and(|repeating| repeating.code == code)
        {
            self.repeating = None;
        }
    }

    /// A key pressed at `now_us` while the switcher chooses what it
    /// `shown`: on, back, among an application's windows, closing,
    /// cancelled or committed; whether the switch ended. A key that moves
    /// the choice or closes shows the list at once, as gnome-shell's
    /// `_showImmediately` does for every key its switcher handles.
    fn choose(
        shown: &SwitcherView,
        symbol: xkb::Keysym,
        code: u32,
        shift: bool,
        desktop: &mut Desktop,
        now_us: i64,
    ) -> bool {
        let windows = &shown.applications[shown.application];
        let chosen_window = &windows[shown.window.unwrap_or(0)];
        let handled = match switcher_key(symbol.raw(), code, shift, shown.window.is_some()) {
            Some(SwitcherKey::Application { backward }) => {
                desktop.change_switcher(now_us, |switcher| switcher.step_application(backward))
            }
            Some(SwitcherKey::Window { backward }) => {
                desktop.change_switcher(now_us, |switcher| switcher.step_window(backward))
            }
            Some(SwitcherKey::Across { backward }) => {
                desktop.change_switcher(now_us, |switcher| switcher.step_across(backward))
            }
            Some(SwitcherKey::ShowWindows) => {
                desktop.change_switcher(now_us, Switcher::show_windows)
            }
            Some(SwitcherKey::HideWindows) => {
                desktop.change_switcher(now_us, Switcher::hide_windows)
            }
            // Asked to close, a window stays chosen until it is gone.
            Some(SwitcherKey::CloseWindow) => {
                desktop.close(chosen_window);
                true
            }
            Some(SwitcherKey::CloseApplication) => {
                for window in windows {
                    desktop.close(window);
                }
                true
            }
            Some(SwitcherKey::Commit) => {
                desktop.commit_switcher();
                return true;
            }
            Some(SwitcherKey::Cancel) => {
                let _cancelled = desktop.end_switcher();
                desktop.hold_keyboard(false);
                return true;
            }
            None => false,
        };
        if handled {
            desktop.show_switcher_now();
        }
        false
    }

    /// Does what the binding `action` says.
    fn act(&mut self, action: Action, desktop: &mut Desktop, now_us: i64) -> Option<Request> {
        match action {
            Action::SwitchApplications { backward } => {
                self.start(Start::Applications, backward, desktop, now_us);
            }
            Action::SwitchGroup { backward } => {
                self.start(Start::Group, backward, desktop, now_us);
            }
            Action::CycleWindows { backward } => {
                let windows = desktop.recent_windows();
                let chosen = if backward {
                    windows.last()
                } else {
                    windows.get(1 % windows.len().max(1))
                };
                if let Some((window, _)) = chosen.cloned() {
                    desktop.focus(&window, Ground::Input);
                }
            }
            Action::SwitchToTerminal(terminal) => return Some(Request::SwitchToTerminal(terminal)),
            Action::Lock => return Some(Request::Lock),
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
                desktop.arrange(window, Mode::Maximised);
            }
            WindowAction::Unmaximise => {
                desktop.arrange(window, Mode::Floating);
            }
            WindowAction::ToggleMaximised => {
                desktop.arrange(
                    window,
                    if mode == Mode::Maximised {
                        Mode::Floating
                    } else {
                        Mode::Maximised
                    },
                );
            }
            WindowAction::ToggleTiled(side) => {
                desktop.arrange(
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

    /// Starts the switcher as `start` says, at `now_us`; the keyboard is
    /// the compositor's while it chooses.
    fn start(&mut self, start: Start, backward: bool, desktop: &mut Desktop, now_us: i64) {
        let windows = desktop.recent_windows();
        if let Some(switcher) = Switcher::start(&windows, start, backward) {
            desktop.start_switcher(switcher, now_us);
            desktop.hold_keyboard(true);
            self.switching = true;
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
    use xkbcommon::xkb::keysyms;

    use super::{
        ABOVE_TAB, Direction, OverviewKey, SwitcherKey, milliseconds, overview_key, switcher_key,
    };

    #[test]
    fn the_switcher_s_keys_are_gnome_s() {
        let key = |raw, shift, windows| switcher_key(raw, 0, shift, windows);
        assert_eq!(
            switcher_key(keysyms::KEY_dead_circumflex, ABOVE_TAB, true, false),
            Some(SwitcherKey::Window { backward: true })
        );
        assert_eq!(
            key(keysyms::KEY_ISO_Left_Tab, true, false),
            Some(SwitcherKey::Application { backward: true })
        );
        assert_eq!(
            key(keysyms::KEY_Tab, false, true),
            Some(SwitcherKey::Application { backward: false })
        );
        assert_eq!(
            key(keysyms::KEY_Left, false, false),
            Some(SwitcherKey::Across { backward: true })
        );
        assert_eq!(
            key(keysyms::KEY_Right, false, true),
            Some(SwitcherKey::Across { backward: false })
        );
        assert_eq!(
            key(keysyms::KEY_Down, false, false),
            Some(SwitcherKey::ShowWindows)
        );
        assert_eq!(
            key(keysyms::KEY_Up, false, true),
            Some(SwitcherKey::HideWindows)
        );
        // W and F4 close a window only where the windows are shown.
        for raw in [keysyms::KEY_w, keysyms::KEY_W, keysyms::KEY_F4] {
            assert_eq!(key(raw, false, true), Some(SwitcherKey::CloseWindow));
            assert_eq!(key(raw, false, false), None);
        }
        for raw in [keysyms::KEY_q, keysyms::KEY_Q] {
            assert_eq!(key(raw, false, false), Some(SwitcherKey::CloseApplication));
        }
        for raw in [
            keysyms::KEY_Return,
            keysyms::KEY_KP_Enter,
            keysyms::KEY_space,
        ] {
            assert_eq!(key(raw, false, false), Some(SwitcherKey::Commit));
        }
        assert_eq!(
            key(keysyms::KEY_Escape, false, false),
            Some(SwitcherKey::Cancel)
        );
        assert_eq!(key(keysyms::KEY_a, false, false), None);
    }

    #[test]
    fn the_overview_s_keys_leave_choose_and_move() {
        assert_eq!(
            overview_key(keysyms::KEY_Escape, false),
            Some(OverviewKey::Leave)
        );
        assert_eq!(
            overview_key(keysyms::KEY_KP_Enter, false),
            Some(OverviewKey::Choose)
        );
        assert_eq!(
            overview_key(keysyms::KEY_Return, true),
            Some(OverviewKey::Choose)
        );
        for (raw, direction) in [
            (keysyms::KEY_Left, Direction::Left),
            (keysyms::KEY_Right, Direction::Right),
            (keysyms::KEY_Up, Direction::Up),
            (keysyms::KEY_Down, Direction::Down),
        ] {
            assert_eq!(overview_key(raw, false), Some(OverviewKey::Move(direction)));
        }
        assert_eq!(
            overview_key(keysyms::KEY_Tab, false),
            Some(OverviewKey::Move(Direction::Next))
        );
        assert_eq!(
            overview_key(keysyms::KEY_Tab, true),
            Some(OverviewKey::Move(Direction::Previous))
        );
        assert_eq!(
            overview_key(keysyms::KEY_ISO_Left_Tab, true),
            Some(OverviewKey::Move(Direction::Previous))
        );
        assert_eq!(overview_key(keysyms::KEY_a, false), None);
    }

    /// Verifies: M22.425. Technique: decision-table. Oracle: gnome-shell's
    /// `TouchpadSwipeGesture` (`GESTURE_FINGER_COUNT`, its allowed modes).
    #[test]
    fn a_swipe_of_three_fingers_or_more_on_the_unlocked_desktop_alone_is_the_desktop_s() {
        use atomos_wayland::seat::Gesture;

        use super::{DESKTOP_SWIPE_FINGERS, Keys, is_desktop_gesture};
        assert_eq!(DESKTOP_SWIPE_FINGERS, 3);
        assert!(is_desktop_gesture(Gesture::Swipe, 3, Keys::Desktop, false));
        assert!(is_desktop_gesture(Gesture::Swipe, 4, Keys::Desktop, false));
        assert!(is_desktop_gesture(Gesture::Swipe, 5, Keys::Desktop, false));
        // Fewer fingers, locked, a kiosk or a greeter: the client's.
        assert!(!is_desktop_gesture(Gesture::Swipe, 2, Keys::Desktop, false));
        assert!(!is_desktop_gesture(Gesture::Swipe, 3, Keys::Desktop, true));
        assert!(!is_desktop_gesture(
            Gesture::Swipe,
            3,
            Keys::Kiosk(None),
            false
        ));
        assert!(!is_desktop_gesture(Gesture::Swipe, 4, Keys::Greeter, false));
        // A pinch and a hold, whatever their fingers: never the desktop's.
        for fingers in [2, 3, 4] {
            assert!(!is_desktop_gesture(
                Gesture::Pinch,
                fingers,
                Keys::Desktop,
                false
            ));
            assert!(!is_desktop_gesture(
                Gesture::Hold,
                fingers,
                Keys::Desktop,
                false
            ));
        }
    }

    #[test]
    fn milliseconds_wrap_round_as_the_protocol_s_do() {
        assert_eq!(milliseconds(1_500), 1);
        assert_eq!(milliseconds(4_294_967_296_000), 0);
        assert_eq!(milliseconds(4_294_967_297_999), 1);
        assert_eq!(milliseconds(-1_000), u32::MAX);
    }
}
