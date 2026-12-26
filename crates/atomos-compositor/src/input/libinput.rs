// SPDX-License-Identifier: GPL-3.0-or-later

//! The seat's devices through libinput: Debian's libinput, its udev
//! backend assigned the seat, every device opened through logind
//! ([`crate::logind`]), so that the compositor needs no right of its own
//! to a device and loses each one when the session does -- Mutter's
//! `MetaSeatImpl` and `MetaInputSettingsNative`.
//!
//! Each device is set as GNOME sets it by default
//! (`org.gnome.desktop.peripherals`): a touchpad taps to click and drags
//! with a tap, scrolls with two fingers, naturally, clicks by the number of
//! fingers on it, and is quiet while keys are typed; a mouse scrolls the
//! traditional way. A keyboard is lit as the locks are. Its events become
//! [`super::Event`]s: a key or a button only where it changes the seat --
//! the first of two keyboards to press a key, the last to let it go --,
//! scrolling as Mutter tells it to clients, ten pixels and 120 parts to a
//! wheel's click, and a touchpad's swipe, pinch and hold as libinput
//! recognises them, with the accelerated motion of their centre that
//! Mutter tells clients. A device found the first time is said, and one
//! logind does not open is said with logind's reason.
//!
//! The session reads the context ([`super::Devices`]): when its descriptor
//! is readable, and after each call that queues events of libinput's own.
//!
//! What only a machine with input devices runs -- the context, the devices'
//! setting, the reading of their events -- is measured in the desktop
//! machine of the release tier, as the KMS screen is
//! (`ci/coverage-machines.tsv`, roadmap M0.101); what it computes is in the
//! pure functions below, tested here.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::rc::Rc;

use atomos_journal::Priority;
use atomos_wayland::seat::{AxisFrame, AxisValue, Gesture, GestureUpdate};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use input::event::gesture::{
    GestureEndEvent as _, GestureEventCoordinates as _, GestureEventTrait as _, GestureHoldEvent,
    GesturePinchEvent, GesturePinchEventTrait as _, GestureSwipeEvent,
};
use input::event::keyboard::{KeyState, KeyboardEventTrait};
use input::event::pointer::{Axis, ButtonState, PointerEvent, PointerScrollEvent};
use input::event::{DeviceEvent, EventTrait, GestureEvent, KeyboardEvent};
use input::{ClickMethod, DeviceCapability, Led, Libinput, LibinputInterface, ScrollMethod};

use super::keyboard::Leds;
use super::{Devices, Error, Event};
use crate::logind::{self, DeviceNumber, Logind};

/// How far a wheel's click scrolls, in logical pixels: Mutter's
/// `DEFAULT_AXIS_STEP_DISTANCE`.
pub const CLICK_DISTANCE: f64 = 10.0;

/// How a device is set: GNOME's defaults for its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a switch of libinput's, as GNOME's settings are"
)]
pub struct Settings {
    /// Whether a tap clicks.
    pub tap: bool,
    /// Whether a tap and a move drag.
    pub tap_drag: bool,
    /// Whether the content moves with the fingers.
    pub natural: bool,
    /// Whether two fingers scroll, rather than an edge.
    pub two_fingers: bool,
    /// Whether a click's button is the number of fingers down, rather than
    /// the area clicked.
    pub click_fingers: bool,
}

/// GNOME's defaults for a device that is a touchpad (`touchpad`, it taps
/// with fingers) or not: `org.gnome.desktop.peripherals.touchpad`'s
/// `tap-to-click`, `tap-and-drag`, `natural-scroll`,
/// `two-finger-scrolling-enabled` and `click-method` `fingers`; a mouse's
/// `natural-scroll` is off.
#[must_use]
pub const fn settings(touchpad: bool) -> Settings {
    Settings {
        tap: touchpad,
        tap_drag: touchpad,
        natural: touchpad,
        two_fingers: touchpad,
        click_fingers: touchpad,
    }
}

/// Whether a key's or a button's change on one device changes the seat:
/// a press is the first of the seat's for that key (`count` 1 after it), a
/// release its last (`count` 0 after it).
#[must_use]
pub const fn changes_seat(pressed: bool, count: u32) -> bool {
    if pressed { count == 1 } else { count == 0 }
}

/// One axis of a wheel's frame: its clicks in 120ths, `None` where the
/// axis did not move.
#[must_use]
pub fn wheel(value120: Option<f64>, natural: bool) -> AxisValue {
    let Some(value120) = value120 else {
        return AxisValue::default();
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a wheel's 120ths of a frame, rounded, are small and whole"
    )]
    let whole = value120.round() as i32;
    AxisValue {
        value: value120 / 120.0 * CLICK_DISTANCE,
        value120: whole,
        stop: false,
        inverted: natural,
    }
}

/// One axis of a finger's or a continuous source's frame: its distance,
/// `None` where the axis did not move, nought where the scroll stopped.
#[must_use]
pub fn glide(value: Option<f64>, natural: bool) -> AxisValue {
    match value {
        None => AxisValue::default(),
        Some(value) => AxisValue {
            value,
            value120: 0,
            stop: value == 0.0,
            inverted: natural,
        },
    }
}

/// A gesture's begin at `time_us`: of the kind `gesture`, with `fingers` as
/// libinput counts them, as nought where the count is below nought, which
/// libinput's never is.
#[must_use]
pub fn begun(time_us: i64, gesture: Gesture, fingers: i32) -> Event {
    Event::GestureBegin {
        time_us,
        gesture,
        fingers: u32::try_from(fingers).unwrap_or_default(),
    }
}

/// A swipe's step at `time_us`: its centre moved by `dx`, `dy`, the
/// accelerated motion Mutter tells clients.
#[must_use]
pub const fn swiped(time_us: i64, dx: f64, dy: f64) -> Event {
    Event::GestureUpdate {
        time_us,
        update: GestureUpdate::Swipe { dx, dy },
    }
}

/// A pinch's step at `time_us`: its centre moved by `delta`, the fingers'
/// spread `scale` times the one at its begin, turned by `rotation` degrees
/// clockwise since the last step.
#[must_use]
pub const fn pinched(time_us: i64, delta: (f64, f64), scale: f64, rotation: f64) -> Event {
    Event::GestureUpdate {
        time_us,
        update: GestureUpdate::Pinch {
            dx: delta.0,
            dy: delta.1,
            scale,
            rotation,
        },
    }
}

/// A gesture's end at `time_us`, `cancelled` where libinput says so.
#[must_use]
pub const fn ended(time_us: i64, cancelled: bool) -> Event {
    Event::GestureEnd { time_us, cancelled }
}

/// The line said of the device at `path`, which logind did not open for
/// the session: libinput goes on without it.
#[must_use]
pub fn refused(path: &Path, error: &logind::Error) -> String {
    format!(
        "the input device {} is not the session's: {}",
        path.display(),
        atomos_error::said(error)
    )
}

/// The lights `leds`, as libinput numbers them.
#[must_use]
pub fn lights(leds: Leds) -> Led {
    let mut lights = Led::empty();
    lights.set(Led::NUMLOCK, leds.num);
    lights.set(Led::CAPSLOCK, leds.caps);
    lights.set(Led::SCROLLLOCK, leds.scroll);
    lights
}

/// The lines said, shared by the context and the opener inside it.
type Said = Rc<RefCell<Vec<(Priority, String)>>>;

/// The devices of the seat, read through libinput.
pub struct Context {
    libinput: Libinput,
    said: Said,
    keyboards: Vec<input::Device>,
    leds: Leds,
    seen: HashSet<String>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("leds", &self.leds)
            .finish_non_exhaustive()
    }
}

/// What opens and closes a device for libinput: logind, which gives the
/// session the device and takes it back.
struct Opener {
    logind: Rc<RefCell<Logind>>,
    taken: HashMap<RawFd, DeviceNumber>,
    said: Said,
}

impl LibinputInterface for Opener {
    fn open_restricted(&mut self, path: &Path, _flags: i32) -> Result<OwnedFd, i32> {
        // logind opens it as it opens every device: read and write,
        // non-blocking, no controlling terminal.
        let taken = self.logind.borrow_mut().take_device(path);
        let (fd, device) = taken.map_err(|error| {
            self.said
                .borrow_mut()
                .push((Priority::Warning, refused(path, &error)));
            atomos_syscall_process::Errno::PERM.raw_os_error()
        })?;
        self.taken.insert(fd.as_raw_fd(), device);
        Ok(fd)
    }

    fn close_restricted(&mut self, fd: OwnedFd) {
        if let Some(device) = self.taken.remove(&fd.as_raw_fd()) {
            // A device logind no longer gives is given back all the same.
            let _given = self.logind.borrow_mut().release_device(device);
        }
    }
}

impl Context {
    /// The devices of the seat `seat`, each opened through `logind`. The
    /// devices found wait in the context's queue, to be read
    /// ([`Devices::events`]).
    ///
    /// # Errors
    ///
    /// When libinput cannot take the seat.
    pub fn new(logind: Rc<RefCell<Logind>>, seat: &str) -> Result<Self, Error> {
        let said = Said::default();
        let mut libinput = Libinput::new_with_udev(Opener {
            logind,
            taken: HashMap::new(),
            said: Rc::clone(&said),
        });
        libinput
            .udev_assign_seat(seat)
            .map_err(|()| Error::Seat(seat.to_owned()))?;
        Ok(Self {
            libinput,
            said,
            keyboards: Vec::new(),
            leds: Leds::default(),
            seen: HashSet::new(),
        })
    }

    /// A device found: set as GNOME sets one of its kind, lit where it is
    /// a keyboard, said the first time.
    fn added(&mut self, mut device: input::Device) {
        set(&mut device);
        if device.has_capability(DeviceCapability::Keyboard) {
            device.led_update(lights(self.leds));
            self.keyboards.push(device.clone());
        }
        if self.seen.insert(device.sysname().to_owned()) {
            self.said.borrow_mut().push((
                Priority::Info,
                format!(
                    "the input device {} ({}) is the session's",
                    device.name(),
                    device.sysname()
                ),
            ));
        }
    }
}

impl Devices for Context {
    fn events(&mut self, width: u32, height: u32) -> Result<Vec<Event>, Error> {
        self.libinput.dispatch().map_err(Error::Read)?;
        let mut events = Vec::new();
        while let Some(event) = self.libinput.next() {
            match event {
                input::Event::Device(DeviceEvent::Added(added)) => self.added(added.device()),
                input::Event::Device(DeviceEvent::Removed(removed)) => {
                    let device = removed.device();
                    self.keyboards.retain(|keyboard| *keyboard != device);
                }
                input::Event::Keyboard(KeyboardEvent::Key(key)) => {
                    let pressed = key.key_state() == KeyState::Pressed;
                    if changes_seat(pressed, key.seat_key_count()) {
                        events.push(Event::Key {
                            time_us: microseconds(key.time_usec()),
                            code: key.key(),
                            pressed,
                        });
                    }
                }
                input::Event::Pointer(pointer) => {
                    events.extend(pointer_event(&pointer, width, height));
                }
                input::Event::Gesture(gesture) => events.extend(gesture_event(&gesture)),
                _ => {}
            }
        }
        Ok(events)
    }

    fn suspend(&mut self) {
        self.libinput.suspend();
    }

    fn resume(&mut self) -> Result<(), Error> {
        self.libinput
            .resume()
            .map_err(|()| Error::Seat(String::from("again")))
    }

    fn set_leds(&mut self, leds: Leds) {
        self.leds = leds;
        for keyboard in &mut self.keyboards {
            keyboard.led_update(lights(leds));
        }
    }

    fn descriptor(&self) -> Result<OwnedFd, io::Error> {
        self.libinput.as_fd().try_clone_to_owned()
    }

    fn take_said(&mut self) -> Vec<(Priority, String)> {
        std::mem::take(&mut self.said.borrow_mut())
    }
}

/// libinput's time, in microseconds of `CLOCK_MONOTONIC`, as the
/// compositor counts it.
fn microseconds(time: u64) -> i64 {
    i64::try_from(time).unwrap_or(i64::MAX)
}

/// A pointer's event as the desktop takes it, where it is one.
fn pointer_event(event: &PointerEvent, width: u32, height: u32) -> Option<Event> {
    use input::event::pointer::PointerEventTrait as _;
    let time_us = microseconds(event.time_usec());
    match event {
        PointerEvent::Motion(motion) => Some(Event::Motion {
            time_us,
            dx: motion.dx(),
            dy: motion.dy(),
        }),
        PointerEvent::MotionAbsolute(motion) => Some(Event::Position {
            time_us,
            x: motion.absolute_x_transformed(width),
            y: motion.absolute_y_transformed(height),
        }),
        PointerEvent::Button(button) => {
            let pressed = button.button_state() == ButtonState::Pressed;
            changes_seat(pressed, button.seat_button_count()).then_some(Event::Button {
                time_us,
                button: button.button(),
                pressed,
            })
        }
        PointerEvent::ScrollWheel(scroll) => {
            let natural = scroll.device().config_scroll_natural_scroll_enabled();
            let axis = |axis| {
                scroll
                    .has_axis(axis)
                    .then(|| scroll.scroll_value_v120(axis))
            };
            Some(Event::Scroll {
                time_us,
                axes: AxisFrame {
                    source: Some(AxisSource::Wheel),
                    vertical: wheel(axis(Axis::Vertical), natural),
                    horizontal: wheel(axis(Axis::Horizontal), natural),
                },
            })
        }
        PointerEvent::ScrollFinger(scroll) => Some(glided(scroll, AxisSource::Finger, time_us)),
        PointerEvent::ScrollContinuous(scroll) => {
            Some(glided(scroll, AxisSource::Continuous, time_us))
        }
        _ => None,
    }
}

/// A touchpad's gesture as the desktop takes it, where it is one: read off
/// libinput's event alone, every value made into the desktop's event by
/// the pure functions above.
fn gesture_event(event: &GestureEvent) -> Option<Event> {
    let time_us = microseconds(event.time_usec());
    let fingers = event.finger_count();
    Some(match event {
        GestureEvent::Swipe(GestureSwipeEvent::Begin(_)) => begun(time_us, Gesture::Swipe, fingers),
        GestureEvent::Swipe(GestureSwipeEvent::Update(step)) => {
            swiped(time_us, step.dx(), step.dy())
        }
        GestureEvent::Swipe(GestureSwipeEvent::End(end)) => ended(time_us, end.cancelled()),
        GestureEvent::Pinch(GesturePinchEvent::Begin(_)) => begun(time_us, Gesture::Pinch, fingers),
        GestureEvent::Pinch(GesturePinchEvent::Update(step)) => pinched(
            time_us,
            (step.dx(), step.dy()),
            step.scale(),
            step.angle_delta(),
        ),
        GestureEvent::Pinch(GesturePinchEvent::End(end)) => ended(time_us, end.cancelled()),
        GestureEvent::Hold(GestureHoldEvent::Begin(_)) => begun(time_us, Gesture::Hold, fingers),
        GestureEvent::Hold(GestureHoldEvent::End(end)) => ended(time_us, end.cancelled()),
        _ => return None,
    })
}

/// A frame of scrolling of fingers or a continuous source.
fn glided<E: PointerScrollEvent + EventTrait>(
    scroll: &E,
    source: AxisSource,
    time_us: i64,
) -> Event {
    let natural = scroll.device().config_scroll_natural_scroll_enabled();
    let axis = |axis| scroll.has_axis(axis).then(|| scroll.scroll_value(axis));
    Event::Scroll {
        time_us,
        axes: AxisFrame {
            source: Some(source),
            vertical: glide(axis(Axis::Vertical), natural),
            horizontal: glide(axis(Axis::Horizontal), natural),
        },
    }
}

/// Sets `device` as GNOME sets one of its kind by default; a setting the
/// device does not have is left.
fn set(device: &mut input::Device) {
    let wanted = settings(device.config_tap_finger_count() > 0);
    if device.config_tap_finger_count() > 0 {
        let _tap = device.config_tap_set_enabled(wanted.tap);
        let _drag = device.config_tap_set_drag_enabled(wanted.tap_drag);
    }
    if device.config_scroll_has_natural_scroll() {
        let _natural = device.config_scroll_set_natural_scroll_enabled(wanted.natural);
    }
    if wanted.two_fingers
        && device
            .config_scroll_methods()
            .contains(&ScrollMethod::TwoFinger)
    {
        let _method = device.config_scroll_set_method(ScrollMethod::TwoFinger);
    }
    if wanted.click_fingers
        && device
            .config_click_methods()
            .contains(&ClickMethod::Clickfinger)
    {
        let _method = device.config_click_set_method(ClickMethod::Clickfinger);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use input::Led;

    use super::{
        CLICK_DISTANCE, Leds, Settings, changes_seat, glide, lights, refused, settings, wheel,
    };
    use crate::logind;

    #[test]
    fn a_device_logind_does_not_open_is_said_with_its_reason() {
        let error = logind::Error::NotADevice {
            path: String::from("/dev/input/event7"),
        };
        assert_eq!(
            refused(Path::new("/dev/input/event7"), &error),
            "the input device /dev/input/event7 is not the session's: \
             /dev/input/event7 is no character device"
        );
    }

    #[test]
    fn each_lock_lights_its_own_light() {
        assert_eq!(lights(Leds::default()), Led::empty());
        assert_eq!(
            lights(Leds {
                num: true,
                caps: true,
                scroll: true,
            }),
            Led::NUMLOCK | Led::CAPSLOCK | Led::SCROLLLOCK
        );
        assert_eq!(
            lights(Leds {
                caps: true,
                ..Leds::default()
            }),
            Led::CAPSLOCK
        );
    }

    #[test]
    fn a_touchpad_is_set_as_gnome_sets_it_and_a_mouse_scrolls_traditionally() {
        assert_eq!(
            settings(true),
            Settings {
                tap: true,
                tap_drag: true,
                natural: true,
                two_fingers: true,
                click_fingers: true,
            }
        );
        let mouse = settings(false);
        assert!(!mouse.natural && !mouse.tap);
    }

    #[test]
    fn only_the_first_press_and_the_last_release_of_a_seat_count() {
        assert!(changes_seat(true, 1));
        assert!(!changes_seat(true, 2));
        assert!(changes_seat(false, 0));
        assert!(!changes_seat(false, 1));
    }

    #[test]
    fn a_wheel_s_click_is_ten_pixels_and_120_parts() {
        let click = wheel(Some(120.0), false);
        assert_eq!(click.value, CLICK_DISTANCE);
        assert_eq!(click.value120, 120);
        assert!(!click.inverted && !click.stop);
        let half = wheel(Some(-60.0), true);
        assert_eq!(half.value, -5.0);
        assert_eq!(half.value120, -60);
        assert!(half.inverted);
        assert_eq!(wheel(None, true), super::AxisValue::default());
    }

    /// Verifies: M22.425. Technique: partition. Oracle: libinput's gesture
    /// events (`libinput_event_gesture_get_*`).
    #[test]
    fn a_gesture_s_begin_steps_and_end_are_the_desktop_s_events() {
        use atomos_wayland::seat::{Gesture, GestureUpdate};

        use super::{Event, begun, ended, pinched, swiped};
        assert_eq!(
            begun(7, Gesture::Pinch, 2),
            Event::GestureBegin {
                time_us: 7,
                gesture: Gesture::Pinch,
                fingers: 2,
            }
        );
        // A count libinput never gives below nought is none.
        assert!(matches!(
            begun(7, Gesture::Hold, -1),
            Event::GestureBegin { fingers: 0, .. }
        ));
        assert_eq!(
            swiped(8, 1.5, -2.0),
            Event::GestureUpdate {
                time_us: 8,
                update: GestureUpdate::Swipe { dx: 1.5, dy: -2.0 },
            }
        );
        assert_eq!(
            pinched(9, (0.5, 0.25), 1.25, -3.0),
            Event::GestureUpdate {
                time_us: 9,
                update: GestureUpdate::Pinch {
                    dx: 0.5,
                    dy: 0.25,
                    scale: 1.25,
                    rotation: -3.0,
                },
            }
        );
        assert_eq!(
            ended(10, true),
            Event::GestureEnd {
                time_us: 10,
                cancelled: true,
            }
        );
    }

    #[test]
    fn fingers_glide_and_stop_at_nought() {
        let moving = glide(Some(3.5), true);
        assert_eq!(moving.value, 3.5);
        assert!(moving.inverted && !moving.stop);
        assert!(glide(Some(0.0), false).stop);
        assert_eq!(glide(None, false), super::AxisValue::default());
    }
}
