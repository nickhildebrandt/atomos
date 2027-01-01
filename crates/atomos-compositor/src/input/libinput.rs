// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/native/meta-input-settings-native.c`; read in behaviour, GNOME's
//! defaults set through the `input` crate.
//!
//! The seat's devices through libinput: Debian's libinput, its udev
//! backend assigned the seat, every device opened through logind
//! ([`crate::logind`]), so that the compositor needs no right of its own
//! to a device and loses each one when the session does -- Mutter's
//! `MetaSeatImpl` and `MetaInputSettingsNative`.
//!
//! Each device is set as GNOME sets it by default
//! (`org.gnome.desktop.peripherals`): a touchpad taps to click and drags
//! with a tap, scrolls with two fingers, naturally, and is quiet while keys
//! are typed; a mouse scrolls the traditional way. One setting departs from
//! GNOME's ([`CLICKPAD`], D-20261229-1128): a clickpad's press takes its
//! button from where it is pressed, libinput's software button areas, so
//! that a press at its lower right is a right click, as on Windows and on
//! the GNOME laptops set so -- a tap of two fingers stays one too. A
//! keyboard is lit as the locks are. Its events become [`super::Event`]s:
//! a key or a button only where it changes the seat --
//! the first of two keyboards to press a key, the last to let it go --,
//! scrolling as Mutter tells it to clients, ten pixels and 120 parts to a
//! wheel's click, a touchpad's swipe, pinch and hold as libinput
//! recognises them, with the accelerated motion of their centre that
//! Mutter tells clients, and a touch screen's points by their seat slots,
//! each a share of the screen the loop counts on its space, as an absolute
//! pointer's position is; the first touch screen found and the last gone
//! are said ([`Event::Touchscreen`]). A drawing tablet and its pad are
//! numbered and described as they are found ([`Plugged`]) -- a pad found
//! before the tablet of its group waits for it --, and said gone as they
//! go ([`Event::TabletGone`]); a tool is numbered and described the first
//! time it comes near a tablet ([`Event::ToolSeen`]), its frames each a
//! share of the screen as a touch's position is, its buttons only where
//! they change the seat, a pad's controls by their place among its
//! groups' and its modes where they change ([`super::tablet`]). Each
//! device taken is said as the catalogue's
//! `input-device-taken`, with its name and event node, every time
//! libinput adds it ([`crate::journal::taken`]), and one logind does not
//! open is said with logind's reason.
//!
//! The context lives on the thread that reads the seat
//! ([`super::reader`], the [`Source`] it reads): read when its descriptor is
//! readable, and after each call that queues events of libinput's own.
//! Each device it opens is opened by the session's loop, which holds the
//! connection to logind ([`Opening`]), and given back to it.
//!
//! What only a machine with input devices runs -- the context, the devices'
//! setting, the reading of their events -- is measured in the desktop
//! machine of the release tier, as the KMS screen is
//! (`ci/coverage-machines.tsv`, roadmap M0.101); what it computes is in the
//! pure functions below, tested here.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::Path;

use atomos_journal::message::compositor::COMPOSITOR_INPUT_DEVICE_REFUSED;
use atomos_journal::{Priority, Said};
use atomos_wayland::seat::{AxisFrame, AxisValue, Gesture, GestureUpdate};
use atomos_wayland::tablet::{Control, GroupInfo, TabletInfo};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use input::event::gesture::{
    GestureEndEvent as _, GestureEventCoordinates as _, GestureEventTrait as _, GestureHoldEvent,
    GesturePinchEvent, GesturePinchEventTrait as _, GestureSwipeEvent,
};
use input::event::keyboard::{KeyState, KeyboardEventTrait};
use input::event::pointer::{Axis, ButtonState, PointerEvent, PointerScrollEvent};
use input::event::tablet_pad::{TabletPadEvent, TabletPadEventTrait as _, TabletPadModeGroup};
use input::event::tablet_tool::{
    ProximityState, TabletTool, TabletToolEvent, TabletToolEventTrait as _, TipState,
};
use input::event::touch::{TouchEventPosition as _, TouchEventSlot as _, TouchEventTrait as _};
use input::event::{DeviceEvent, EventTrait, GestureEvent, KeyboardEvent, TouchEvent};
use input::{ClickMethod, DeviceCapability, Led, Libinput, LibinputInterface, ScrollMethod};

use super::keyboard::Leds;
use super::reader::{Opening, Source};
use super::tablet::{self, Plugged, ToolAxes, ToolFrame, ToolSeen};
use super::{Error, Event};
use crate::desktop::Fingers;
use crate::journal;
use crate::logind::{self, DeviceNumber};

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
    /// How a clickpad's press chooses its button, where the device is one
    /// and libinput offers the method on it; `None` leaves the device's own.
    pub click: Option<ClickMethod>,
}

/// How a clickpad's press chooses its button: by the area pressed,
/// libinput's software button areas -- the lower edge's right part a right
/// click, its middle a middle click, the rest of the pad a left click; a
/// tap of two fingers a right click and of three a middle click all the
/// same -- in place of GNOME's `click-method` `fingers`, which makes only
/// two fingers a right click and the lower right corner a left one (the
/// owner, D-20261229-1128, narrowed by D-20261229-1131: a press on the
/// pad's right, as his hand is used to).
///
/// libinput sets one method at a time (`libinput.c`,
/// `libinput_device_config_click_set_method`: "a single valid method"),
/// and under this one a press of two fingers in the pad's main area is a
/// left click (`evdev-mt-touchpad-buttons.c`,
/// `tp_post_clickpadbutton_buttons`: "main or no area ... is always
/// `BTN_LEFT`"), and a thumb resting in a button area gives that area's
/// button to a press beside it: the areas ask no touch whether it is a
/// thumb. The areas are libinput's own, as GNOME's `areas` has them: the
/// lower 10 mm, or 15 % of a pad under 67 mm high, its right button from
/// five eighths of the width and its middle one from three eighths -- a
/// middle button 10 mm wide where libinput's quirks mark the pad's buttons
/// visible (`tp_init_softbuttons`, libinput 1.28.1). It is set on every
/// clickpad that offers it, also on those whose libinput default is
/// `fingers` (Apple's, Chromebooks, some System76 and Clevo models,
/// `tp_click_get_default_method`), as the ruling has it for every
/// clickpad.
pub const CLICKPAD: ClickMethod = ClickMethod::ButtonAreas;

/// GNOME's defaults for a device that is a touchpad (`touchpad`, it taps
/// with fingers) or not: `org.gnome.desktop.peripherals.touchpad`'s
/// `tap-to-click`, `tap-and-drag`, `natural-scroll` and
/// `two-finger-scrolling-enabled`, and a clickpad's press by its areas
/// ([`CLICKPAD`]) in place of its `click-method`; a mouse's
/// `natural-scroll` is off.
#[must_use]
pub const fn settings(touchpad: bool) -> Settings {
    Settings {
        tap: touchpad,
        tap_drag: touchpad,
        natural: touchpad,
        two_fingers: touchpad,
        click: if touchpad { Some(CLICKPAD) } else { None },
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

/// A swipe's step at `time_us`: its centre moved by `delta`, the
/// accelerated motion Mutter tells clients, and by `fingers`, the fingers'
/// own motion the desktop's swipes go by.
#[must_use]
pub const fn swiped(time_us: i64, delta: (f64, f64), fingers: Fingers) -> Event {
    Event::GestureUpdate {
        time_us,
        update: GestureUpdate::Swipe {
            dx: delta.0,
            dy: delta.1,
        },
        fingers: Some(fingers),
    }
}

/// `value` in single precision, as the desktop's swipes take a step of
/// the fingers (`desktop::Fingers`).
fn single(value: f64) -> f32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a step of the fingers, a few units, which single precision holds"
    )]
    let single = value as f32;
    single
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
        fingers: None,
    }
}

/// A touch's down at `time_us` of the point in `seat_slot`, at `x`, `y` as
/// shares of the screen; none for a slot past the protocol's numbers,
/// which libinput's never is.
#[must_use]
pub fn touched(time_us: i64, seat_slot: u32, x: f64, y: f64) -> Option<Event> {
    Some(Event::TouchDown {
        time_us,
        point: i32::try_from(seat_slot).ok()?,
        x,
        y,
    })
}

/// A touch's motion at `time_us`, as [`touched`] reads it.
#[must_use]
pub fn touch_moved(time_us: i64, seat_slot: u32, x: f64, y: f64) -> Option<Event> {
    Some(Event::TouchMotion {
        time_us,
        point: i32::try_from(seat_slot).ok()?,
        x,
        y,
    })
}

/// A touch's up at `time_us`, as [`touched`] reads its slot.
#[must_use]
pub fn lifted(time_us: i64, seat_slot: u32) -> Option<Event> {
    Some(Event::TouchUp {
        time_us,
        point: i32::try_from(seat_slot).ok()?,
    })
}

/// What a device's coming or going changes of the touch screens, which
/// were `before` and are `after` in number: the first come or the last
/// gone said, nothing else. A change of the devices has no time of its
/// own; the gate and the queue never hold it.
#[must_use]
pub const fn touchscreens_changed(before: usize, after: usize) -> Option<Event> {
    match (before, after) {
        (0, 1..) => Some(Event::Touchscreen {
            time_us: 0,
            present: true,
        }),
        (1.., 0) => Some(Event::Touchscreen {
            time_us: 0,
            present: false,
        }),
        _ => None,
    }
}

/// A gesture's end at `time_us`, `cancelled` where libinput says so.
#[must_use]
pub const fn ended(time_us: i64, cancelled: bool) -> Event {
    Event::GestureEnd { time_us, cancelled }
}

/// The entry said of the device at `path`, which logind did not open for
/// the session: libinput goes on without it.
#[must_use]
pub fn refused(path: &Path, error: &logind::Error) -> Said {
    (
        Priority::Warning,
        &COMPOSITOR_INPUT_DEVICE_REFUSED,
        format!(
            "the input device {} is not the session's: {}",
            path.display(),
            atomos_error::said(error)
        ),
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

/// A tablet's pad found, and what its events are read by.
struct Pad {
    device: input::Device,
    /// The context's number of it.
    number: u32,
    /// For each of its groups, the numbers of its rings, its strips and its
    /// dials in it.
    rings: Vec<Vec<u32>>,
    strips: Vec<Vec<u32>>,
    dials: Vec<Vec<u32>>,
    /// Each group's mode, as last told.
    modes: Vec<u32>,
}

/// The devices of the seat, read through libinput.
pub struct Context {
    libinput: Libinput,
    said: Vec<Said>,
    /// The event nodes of the devices libinput added since the last read.
    added: Vec<String>,
    keyboards: Vec<input::Device>,
    /// The touch screens, whose number says whether the seat has one.
    touchscreens: Vec<input::Device>,
    leds: Leds,
    /// The number given last to a tablet, a pad or a tool.
    numbered: u32,
    /// The tablets and pads plugged since the last read, described.
    plugged: Vec<Plugged>,
    /// The tablets, each with its number.
    tablets: Vec<(input::Device, u32)>,
    /// The pads described.
    pads: Vec<Pad>,
    /// The pads whose tablet was not found yet: described once it is.
    waiting_pads: Vec<input::Device>,
    /// Each tool seen, with its tablet's number and its own.
    tools: Vec<(TabletTool, u32, u32)>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("leds", &self.leds)
            .finish_non_exhaustive()
    }
}

/// What opens and closes a device for libinput: the session's loop, which
/// asks logind, which gives the session the device and takes it back; the
/// loop says a device logind refused.
struct Opener {
    opening: Opening,
    taken: BTreeMap<RawFd, DeviceNumber>,
}

impl LibinputInterface for Opener {
    fn open_restricted(&mut self, path: &Path, _flags: i32) -> Result<OwnedFd, i32> {
        // logind opens it as it opens every device: read and write,
        // non-blocking, no controlling terminal.
        let (fd, device) = self
            .opening
            .open(path)
            .ok_or_else(|| atomos_syscall_process::Errno::PERM.raw_os_error())?;
        self.taken.insert(fd.as_raw_fd(), device);
        Ok(fd)
    }

    fn close_restricted(&mut self, fd: OwnedFd) {
        if let Some(device) = self.taken.remove(&fd.as_raw_fd()) {
            // A device logind no longer gives is given back all the same.
            self.opening.close(device);
        }
    }
}

impl Context {
    /// The devices of the seat `seat`, each opened through `opening`. The
    /// devices found wait in the context's queue, to be read
    /// ([`Source::read`]).
    ///
    /// # Errors
    ///
    /// When libinput cannot take the seat.
    pub fn new(opening: Opening, seat: &str) -> Result<Self, Error> {
        let mut libinput = Libinput::new_with_udev(Opener {
            opening,
            taken: BTreeMap::new(),
        });
        libinput
            .udev_assign_seat(seat)
            .map_err(|()| Error::Seat(seat.to_owned()))?;
        Ok(Self {
            libinput,
            said: Vec::new(),
            added: Vec::new(),
            keyboards: Vec::new(),
            touchscreens: Vec::new(),
            leds: Leds::default(),
            numbered: 0,
            plugged: Vec::new(),
            tablets: Vec::new(),
            pads: Vec::new(),
            waiting_pads: Vec::new(),
            tools: Vec::new(),
        })
    }

    /// A number given to no tablet, pad or tool before.
    const fn number(&mut self) -> u32 {
        self.numbered = self.numbered.wrapping_add(1);
        self.numbered
    }

    /// A tablet found, numbered and described, and each pad of its group
    /// that waited for it.
    fn tablet_added(&mut self, device: &input::Device) {
        let number = self.number();
        self.plugged.push(Plugged::Tablet {
            device: number,
            info: TabletInfo {
                name: tablet::name(device.name().into_owned()),
                vendor: device.id_vendor(),
                product: device.id_product(),
                path: tablet::node_path(device.sysname()),
                bus: tablet::bus(device.id_bustype()),
            },
        });
        self.tablets.push((device.clone(), number));
        let group = device.device_group();
        let (found, waiting) = std::mem::take(&mut self.waiting_pads)
            .into_iter()
            .partition(|pad| pad.device_group() == group);
        self.waiting_pads = waiting;
        for pad in found {
            self.pad_added(&pad, number);
        }
    }

    /// A pad of the tablet numbered `tablet`, numbered and described:
    /// each group with its buttons, rings, strips and dials, as Mutter's
    /// `meta-wayland-tablet-pad-group.c` hands them out.
    fn pad_added(&mut self, device: &input::Device, tablet: u32) {
        let number = self.number();
        let count = |value: i32| u32::try_from(value).unwrap_or_default();
        let length = |held: &[u32]| u32::try_from(held.len()).unwrap_or_default();
        let buttons = count(device.tablet_pad_number_of_buttons());
        let rings = count(device.tablet_pad_number_of_rings());
        let strips = count(device.tablet_pad_number_of_strips());
        let groups: Vec<TabletPadModeGroup> = (0..count(device.tablet_pad_number_of_mode_groups()))
            .filter_map(|index| device.tablet_pad_mode_group(index))
            .collect();
        let dials = tablet::counted(|dial| groups.iter().any(|group| group.has_dial(dial)));
        let held = |total: u32, has: &dyn Fn(&TabletPadModeGroup, u32) -> bool| -> Vec<Vec<u32>> {
            groups
                .iter()
                .map(|group| (0..total).filter(|number| has(group, *number)).collect())
                .collect()
        };
        let pad = Pad {
            device: device.clone(),
            number,
            rings: held(rings, &|group, ring| group.has_ring(ring)),
            strips: held(strips, &|group, strip| group.has_strip(strip)),
            dials: held(dials, &|group, dial| group.has_dial(dial)),
            modes: groups.iter().map(TabletPadModeGroup::mode).collect(),
        };
        let described = groups
            .iter()
            .enumerate()
            .map(|(index, group)| GroupInfo {
                buttons: (0..buttons)
                    .filter(|button| group.has_button(*button))
                    .collect(),
                rings: pad.rings.get(index).map_or(0, |held| length(held)),
                strips: pad.strips.get(index).map_or(0, |held| length(held)),
                dials: pad.dials.get(index).map_or(0, |held| length(held)),
                modes: group.number_of_modes(),
                mode: group.mode(),
            })
            .collect();
        self.plugged.push(Plugged::Pad {
            device: number,
            tablet,
            path: tablet::node_path(device.sysname()),
            buttons,
            groups: described,
        });
        self.pads.push(pad);
    }

    /// A tool's event, where its tablet is known: the tool seen first, its
    /// frame, or its button where it changes the seat.
    fn tool_event(&mut self, event: &TabletToolEvent, events: &mut Vec<Event>) {
        let device = event.device();
        let Some(tablet) = self
            .tablets
            .iter()
            .find(|(known, _)| *known == device)
            .map(|(_, number)| *number)
        else {
            return;
        };
        let time_us = microseconds(event.time_usec());
        let tool = event.tool();
        let known = self
            .tools
            .iter()
            .find(|(known, on, _)| *known == tool && *on == tablet)
            .map(|(.., number)| *number);
        let Some(number) = known.or_else(|| self.tool_seen(tool, tablet, time_us, events)) else {
            return;
        };
        let mut frame = ToolFrame {
            x: event.x_transformed(1),
            y: event.y_transformed(1),
            pressure: tablet::normalised(event.pressure()),
            distance: tablet::normalised(event.distance()),
            tilt: (
                tablet::degrees(event.tilt_x()),
                tablet::degrees(event.tilt_y()),
            ),
            rotation: tablet::degrees(event.rotation()),
            slider: tablet::slider(event.slider_position()),
            wheel: tablet::degrees(event.wheel_delta()),
            clicks: tablet::clicks(event.wheel_delta_discrete()),
            proximity: None,
            tip: None,
        };
        match event {
            TabletToolEvent::Proximity(near) => {
                frame.proximity = Some(near.proximity_state() == ProximityState::In);
            }
            TabletToolEvent::Tip(tip) => frame.tip = Some(tip.tip_state() == TipState::Down),
            TabletToolEvent::Button(button) => {
                let pressed = button.button_state() == ButtonState::Pressed;
                if changes_seat(pressed, button.seat_button_count()) {
                    events.push(Event::ToolButton {
                        time_us,
                        tool: number,
                        button: button.button(),
                        pressed,
                    });
                }
                return;
            }
            _ => {}
        }
        events.push(Event::Tool {
            time_us,
            tool: number,
            frame,
        });
    }

    /// A tool first seen over the tablet numbered `tablet` at `time_us`:
    /// numbered and said seen; none where tablet-v2 serves no tool of its
    /// kind.
    fn tool_seen(
        &mut self,
        tool: TabletTool,
        tablet: u32,
        time_us: i64,
        events: &mut Vec<Event>,
    ) -> Option<u32> {
        let kind = tool.tool_type().and_then(tablet::tool_kind)?;
        let number = self.number();
        events.push(Event::ToolSeen {
            time_us,
            tool: number,
            seen: ToolSeen {
                tablet,
                kind,
                serial: tool.serial(),
                wacom_id: tool.tool_id(),
                axes: ToolAxes {
                    pressure: tool.has_pressure(),
                    distance: tool.has_distance(),
                    tilt: tool.has_tilt(),
                    rotation: tool.has_rotation(),
                    slider: tool.has_slider(),
                    wheel: tool.has_wheel(),
                },
            },
        });
        self.tools.push((tool, tablet, number));
        Some(number)
    }

    /// A pad's event, where the pad is described: its group's mode first
    /// where it changed, then its button, ring, strip or dial.
    fn pad_event(&mut self, event: &TabletPadEvent, events: &mut Vec<Event>) {
        let device = event.device();
        let Some(pad) = self.pads.iter_mut().find(|pad| pad.device == device) else {
            return;
        };
        let time_us = microseconds(event.time_usec());
        let group = event.mode_group().index();
        let mode = event.mode();
        if let Some(told) = usize::try_from(group)
            .ok()
            .and_then(|index| pad.modes.get_mut(index))
            && *told != mode
        {
            *told = mode;
            events.push(Event::PadMode {
                time_us,
                pad: pad.number,
                group,
                mode,
            });
        }
        let control = match event {
            TabletPadEvent::Button(button) => {
                events.push(Event::PadButton {
                    time_us,
                    pad: pad.number,
                    button: button.button_number(),
                    pressed: button.button_state() == ButtonState::Pressed,
                });
                return;
            }
            TabletPadEvent::Ring(ring) => {
                tablet::control_index(&pad.rings, ring.number()).map(|index| Control::Ring {
                    index,
                    angle: tablet::ring_angle(ring.position()),
                })
            }
            TabletPadEvent::Strip(strip) => {
                tablet::control_index(&pad.strips, strip.number()).map(|index| Control::Strip {
                    index,
                    position: tablet::strip_position(strip.position()),
                })
            }
            TabletPadEvent::Dial(dial) => {
                tablet::control_index(&pad.dials, dial.number()).map(|index| Control::Dial {
                    index,
                    value120: tablet::dial_value(dial.dial_v120()),
                })
            }
            _ => None,
        };
        if let Some(control) = control {
            events.push(Event::PadControl {
                time_us,
                pad: pad.number,
                control,
            });
        }
    }

    /// A device found: set as GNOME sets one of its kind, lit where it is
    /// a keyboard, said taken -- each time, so that a device made anew on
    /// the node of one gone is said too (decision 0263, amendment of
    /// 2026-12-26) --, and its node kept for the session's observer: from
    /// now on what it sends reaches the session
    /// ([`super::Devices::take_taken`]).
    fn added(&mut self, mut device: input::Device, events: &mut Vec<Event>) {
        set(&mut device);
        if device.has_capability(DeviceCapability::Keyboard) {
            device.led_update(lights(self.leds));
            self.keyboards.push(device.clone());
        }
        if device.has_capability(DeviceCapability::Touch) {
            let before = self.touchscreens.len();
            self.touchscreens.push(device.clone());
            events.extend(touchscreens_changed(before, self.touchscreens.len()));
        }
        if device.has_capability(DeviceCapability::TabletTool) {
            self.tablet_added(&device);
        }
        if device.has_capability(DeviceCapability::TabletPad) {
            let group = device.device_group();
            match self
                .tablets
                .iter()
                .find(|(tablet, _)| tablet.device_group() == group)
                .map(|(_, number)| *number)
            {
                Some(tablet) => self.pad_added(&device, tablet),
                None => self.waiting_pads.push(device.clone()),
            }
        }
        journal::taken(&device.name(), device.sysname());
        self.added.push(device.sysname().to_owned());
    }

    /// A device gone: no longer lit, nor counted as a touch screen; a
    /// tablet or a pad said gone, a tablet's tools with it.
    fn removed(&mut self, device: &input::Device, events: &mut Vec<Event>) {
        self.keyboards.retain(|keyboard| keyboard != device);
        let before = self.touchscreens.len();
        self.touchscreens
            .retain(|touchscreen| touchscreen != device);
        events.extend(touchscreens_changed(before, self.touchscreens.len()));
        if let Some(at) = self.tablets.iter().position(|(tablet, _)| tablet == device) {
            let (_, number) = self.tablets.remove(at);
            self.tools.retain(|(_, tablet, _)| *tablet != number);
            events.push(Event::TabletGone {
                time_us: 0,
                device: number,
            });
        }
        if let Some(at) = self.pads.iter().position(|pad| pad.device == *device) {
            let pad = self.pads.remove(at);
            events.push(Event::TabletGone {
                time_us: 0,
                device: pad.number,
            });
        }
        self.waiting_pads.retain(|pad| pad != device);
    }
}

impl AsFd for Context {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.libinput.as_fd()
    }
}

impl Source for Context {
    fn read(
        &mut self,
        events: &mut Vec<Event>,
        said: &mut Vec<Said>,
        added: &mut Vec<String>,
        plugged: &mut Vec<Plugged>,
    ) -> Result<(), Error> {
        let dispatched = self.libinput.dispatch().map_err(Error::Read);
        while let Some(event) = self.libinput.next() {
            match event {
                input::Event::Device(DeviceEvent::Added(added)) => {
                    self.added(added.device(), events);
                }
                input::Event::Device(DeviceEvent::Removed(removed)) => {
                    self.removed(&removed.device(), events);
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
                input::Event::Pointer(pointer) => events.extend(pointer_event(&pointer)),
                input::Event::Gesture(gesture) => events.extend(gesture_event(&gesture)),
                input::Event::Touch(touch) => events.extend(touch_event(&touch)),
                input::Event::Tablet(tool) => self.tool_event(&tool, events),
                input::Event::TabletPad(pad) => self.pad_event(&pad, events),
                _ => {}
            }
        }
        said.append(&mut self.said);
        added.append(&mut self.added);
        plugged.append(&mut self.plugged);
        dispatched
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
}

/// libinput's time, in microseconds of `CLOCK_MONOTONIC`, as the
/// compositor counts it.
fn microseconds(time: u64) -> i64 {
    i64::try_from(time).unwrap_or(i64::MAX)
}

/// A pointer's event as the desktop takes it, where it is one; a position
/// as a share of the output, which the loop counts on the output it has
/// when it takes it.
fn pointer_event(event: &PointerEvent) -> Option<Event> {
    use input::event::pointer::PointerEventTrait as _;
    let time_us = microseconds(event.time_usec());
    match event {
        PointerEvent::Motion(motion) => Some(Event::Motion {
            time_us,
            dx: motion.dx(),
            dy: motion.dy(),
            dx_unaccelerated: motion.dx_unaccelerated(),
            dy_unaccelerated: motion.dy_unaccelerated(),
        }),
        PointerEvent::MotionAbsolute(motion) => Some(Event::Position {
            time_us,
            x: motion.absolute_x_transformed(1),
            y: motion.absolute_y_transformed(1),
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
        GestureEvent::Swipe(GestureSwipeEvent::Update(step)) => swiped(
            time_us,
            (step.dx(), step.dy()),
            Fingers {
                dx: single(step.dx_unaccelerated()),
                dy: single(step.dy_unaccelerated()),
                natural: step.device().config_scroll_natural_scroll_enabled(),
            },
        ),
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

/// A touch screen's event as the desktop takes it, where it is one: its
/// position a share of the screen, as an absolute pointer's is.
fn touch_event(event: &TouchEvent) -> Option<Event> {
    let time_us = microseconds(event.time_usec());
    match event {
        TouchEvent::Down(down) => touched(
            time_us,
            down.seat_slot(),
            down.x_transformed(1),
            down.y_transformed(1),
        ),
        TouchEvent::Motion(motion) => touch_moved(
            time_us,
            motion.seat_slot(),
            motion.x_transformed(1),
            motion.y_transformed(1),
        ),
        TouchEvent::Up(up) => lifted(time_us, up.seat_slot()),
        TouchEvent::Frame(_) => Some(Event::TouchFrame { time_us }),
        TouchEvent::Cancel(_) => Some(Event::TouchCancel { time_us }),
        _ => None,
    }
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
    // A touchpad of real buttons is offered no method, and keeps them.
    if let Some(click) = wanted.click
        && device.config_click_methods().contains(&click)
    {
        let _method = device.config_click_set_method(click);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_INPUT_DEVICE_REFUSED;
    use input::{ClickMethod, Led};

    use super::{
        CLICK_DISTANCE, Leds, Settings, changes_seat, glide, lights, refused, settings, wheel,
    };
    use crate::logind;

    #[test]
    fn a_device_logind_does_not_open_is_said_with_its_reason() {
        let error = logind::Error::NotADevice {
            path: String::from("/dev/input/event7"),
        };
        let (priority, message, line) = refused(Path::new("/dev/input/event7"), &error);
        assert_eq!(
            (priority, message.id),
            (Priority::Warning, COMPOSITOR_INPUT_DEVICE_REFUSED.id)
        );
        // The device, and why, with every cause.
        assert_eq!(
            line,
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

    /// Verifies: REQ-COMPOSITOR-23, M22.739. Technique: partition. Oracle: GNOME's
    /// `org.gnome.desktop.peripherals.touchpad` defaults, its `click-method`
    /// replaced by the owner's D-20261229-1128.
    #[test]
    fn a_touchpad_is_set_as_gnome_sets_it_but_clicks_by_its_areas() {
        assert_eq!(
            settings(true),
            Settings {
                tap: true,
                tap_drag: true,
                natural: true,
                two_fingers: true,
                click: Some(ClickMethod::ButtonAreas),
            }
        );
        // A mouse scrolls traditionally, taps nothing and keeps its
        // buttons.
        assert_eq!(
            settings(false),
            Settings {
                tap: false,
                tap_drag: false,
                natural: false,
                two_fingers: false,
                click: None,
            }
        );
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

        use super::{Event, Fingers, begun, ended, pinched, swiped};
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
        let fingers = Fingers {
            dx: 1.0,
            dy: -1.25,
            natural: true,
        };
        assert_eq!(
            swiped(8, (1.5, -2.0), fingers),
            Event::GestureUpdate {
                time_us: 8,
                update: GestureUpdate::Swipe { dx: 1.5, dy: -2.0 },
                fingers: Some(fingers),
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
                fingers: None,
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

    /// Verifies: M22.155. Technique: boundary values of the seat slot.
    /// Oracle: libinput's touch events (`libinput_event_touch_get_seat_slot`,
    /// a number from nought) and `wl_touch`'s `int` id.
    #[test]
    fn a_touch_s_slot_is_its_point_and_one_past_the_protocol_s_numbers_is_none() {
        use super::{Event, lifted, touch_moved, touched};
        assert_eq!(
            touched(1, 3, 0.25, 0.5),
            Some(Event::TouchDown {
                time_us: 1,
                point: 3,
                x: 0.25,
                y: 0.5,
            })
        );
        assert_eq!(
            touch_moved(2, 3, 0.5, 0.75),
            Some(Event::TouchMotion {
                time_us: 2,
                point: 3,
                x: 0.5,
                y: 0.75,
            })
        );
        assert_eq!(
            lifted(3, 3),
            Some(Event::TouchUp {
                time_us: 3,
                point: 3
            })
        );
        let past = u32::try_from(i32::MAX).expect("positive") + 1;
        assert_eq!(touched(1, past, 0.0, 0.0), None);
        assert_eq!(touch_moved(1, past, 0.0, 0.0), None);
        assert_eq!(lifted(1, past), None);
    }

    /// Verifies: M22.155. Technique: state transition of the touch
    /// screens' number. Oracle: Mutter's seat, which has the touch
    /// capability while a touch screen is there.
    #[test]
    fn the_first_touch_screen_come_and_the_last_gone_are_said_and_nothing_else() {
        use super::{Event, touchscreens_changed};
        let present = |present| {
            Some(Event::Touchscreen {
                time_us: 0,
                present,
            })
        };
        assert_eq!(touchscreens_changed(0, 1), present(true));
        assert_eq!(touchscreens_changed(1, 0), present(false));
        assert_eq!(touchscreens_changed(1, 2), None);
        assert_eq!(touchscreens_changed(2, 1), None);
        assert_eq!(touchscreens_changed(0, 0), None);
    }

    #[test]
    fn fingers_glide_and_stop_at_nought() {
        let moving = glide(Some(3.5), true);
        assert_eq!(moving.value, 3.5);
        assert!(moving.inverted && !moving.stop);
        assert!(glide(Some(0.0), false).stop);
        assert_eq!(glide(None, false), super::AxisValue::default());
    }

    #[test]
    fn a_step_of_the_fingers_is_held_in_single_precision_as_near_as_it_goes() {
        use super::single;
        assert_eq!(single(-12.5), -12.5_f32);
        // A third has no exact form in either: the nearest single.
        assert_eq!(single(1.0 / 3.0), 1.0_f32 / 3.0);
        assert_eq!(single(0.0), 0.0_f32);
    }
}
