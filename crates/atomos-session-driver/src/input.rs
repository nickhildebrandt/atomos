// SPDX-License-Identifier: Apache-2.0

//! The injector: virtual input devices a test drives a machine with, made
//! through `/dev/uinput` by `atomos-syscall`'s requests (roadmap M22.102's
//! injector, taken on hardware by M22.33; decision 0263) -- the one
//! injector, which the hardware harness's claims and the test agent's
//! person both type and point with (D-20261227-1526-4, roadmap M22.709).
//!
//! - a **pointer**, a mouse of two relative axes and a left button;
//! - a **touchpad**, which udev's `input_id` and libinput take as one:
//!   up to four fingers' positions on absolute axes with a resolution --
//!   100 by 66 mm at 12 units a millimetre -- multitouch's four slots and
//!   tracking ids, `BTN_TOUCH` and the `BTN_TOOL_*` key of each count of
//!   fingers, and the pointer and buttonpad properties, so that its events
//!   go through libinput's touchpad path (its acceleration, its hysteresis,
//!   its palm and thumb checks, and its gestures: scrolling with two
//!   fingers, a pinch, a hold, a swipe of three or four);
//! - a **keyboard**, the key codes from Escape to L -- the first 32,
//!   Escape to S, Tab among them, which udev's `input_id` reads a full
//!   keyboard by, so that libinput takes it as one, and Return, the left
//!   Ctrl and the letters D, F, G, K and L above them -- and [`MORE_KEYS`]:
//!   the letters Z to M, the full stop and the space bar, so that every
//!   letter of a name and of the harness's typed prose is typed, the
//!   shell's Alt and Super, the keys `files-resize` types and the keys the
//!   apps' shortcuts name that lie past L; it has no autorepeat
//!   (`EV_REP`), so that a key held is pressed once;
//! - a **placing pointer**, a mouse whose two axes are absolute and span
//!   the screen's logical space unit by unit, and a left button: libinput
//!   maps an absolute pointer's axis onto the space it is given --
//!   `(value - minimum) * width / (maximum - minimum + 1)` --, so that a
//!   value is a logical pixel exactly, as a virtual machine's tablet is
//!   read, with no acceleration between the claim and the screen;
//! - a **lid**, a switch, which udev tags as a power switch and logind
//!   reads as the machine's lid;
//! - a **touch screen**, a direct multitouch device of two slots whose
//!   axes span the screen's logical space unit by unit, as the placing
//!   pointer's do, which libinput takes as a touch screen (roadmap
//!   M22.155);
//! - a **pen**, a direct tablet -- a pen's tool key, its tip's touch, its
//!   lower button and its pressure -- over the same space, which libinput
//!   takes as a drawing tablet with its stylus. A tablet's axes need a
//!   resolution: [`PEN_RESOLUTION`] units a millimetre.
//!
//! A device is made by a [`Maker`] and sends through an [`Emitter`]: on the
//! machine, its `/dev/uinput` ([`Uinput`]) and
//! `atomos-syscall`'s device; in a test, a recorder of what was sent.
//! Only root opens `/dev/uinput`. A device is taken away when its value is
//! dropped, and the kernel takes it away when the program ends however it
//! ends: no virtual device outlives a run. Nothing of this is in a shipped
//! image: the test agent links it, in a test image's layer alone, and the
//! hardware harness is copied to a machine for one run.

use std::path::PathBuf;

use atomos_syscall::uinput::{
    ABSOLUTE_PRESSURE, ABSOLUTE_X, ABSOLUTE_Y, Axis, BUS_VIRTUAL, BUTTON_LEFT, BUTTON_STYLUS,
    BUTTON_TOOL_DOUBLETAP, BUTTON_TOOL_FINGER, BUTTON_TOOL_PEN, BUTTON_TOOL_QUADTAP,
    BUTTON_TOOL_TRIPLETAP, BUTTON_TOUCH, Description, Device, Emitter, Event, KEY_B, KEY_C,
    KEY_COMMA, KEY_DOT, KEY_DOWN, KEY_ESCAPE, KEY_F10, KEY_HOME, KEY_L, KEY_LEFT, KEY_LEFT_ALT,
    KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_M, KEY_N, KEY_RIGHT, KEY_SPACE, KEY_UP, KEY_V, KEY_X, KEY_Z,
    Kind, MULTITOUCH_POSITION_X, MULTITOUCH_POSITION_Y, MULTITOUCH_SLOT, MULTITOUCH_TRACKING_ID,
    PROPERTY_BUTTONPAD, PROPERTY_DIRECT, PROPERTY_POINTER, RELATIVE_X, RELATIVE_Y, SWITCH_LID,
};
use atomos_syscall_process::Errno;

/// The vendor number the injector's devices carry: none a real device has
/// on the virtual bus.
pub const VENDOR: u16 = 0xa705;

/// The touchpad's width in its units: 100 mm at [`TOUCHPAD_RESOLUTION`].
pub const TOUCHPAD_WIDTH: i32 = 1_200;

/// The touchpad's height in its units: 66 mm.
pub const TOUCHPAD_HEIGHT: i32 = 800;

/// The touchpad's units a millimetre.
pub const TOUCHPAD_RESOLUTION: i32 = 12;

/// The most fingers the touchpad tells apart: a slot each.
pub const TOUCHPAD_FINGERS: usize = 4;

/// The touchpad's last slot: one a finger, counted from nought.
const LAST_SLOT: i32 = 3;

/// The `BTN_TOOL_*` key of each count of fingers, one to four: libinput
/// counts the fingers by them as well as by the slots.
const FINGER_TOOLS: [u16; TOUCHPAD_FINGERS] = [
    BUTTON_TOOL_FINGER,
    BUTTON_TOOL_DOUBLETAP,
    BUTTON_TOOL_TRIPLETAP,
    BUTTON_TOOL_QUADTAP,
];

atomos_error::error! {
    /// Why a device was not made or did not send.
    #[derive(Debug)]
    pub enum Error {
        /// `/dev/uinput` could not be opened: not root, or no uinput.
        #[error("{} could not be opened", path.display())]
        Opened {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The kernel refused to make the device.
        #[error("the virtual device {name:?} was not made")]
        Made {
            /// Its name.
            name: String,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// The kernel refused an event.
        #[error("an event was not sent")]
        Sent(#[source] Errno),
        /// The device's name under `/sys/class/input` was not read.
        #[error("the virtual device's name in sysfs was not read")]
        Named(#[source] Errno),
    }
}

/// What makes a device.
pub trait Maker {
    /// The device it makes.
    type Made: Emitter;

    /// The device `description` describes.
    ///
    /// # Errors
    ///
    /// [`Error::Opened`] or [`Error::Made`].
    fn make(&self, description: &Description) -> Result<Self::Made, Error>;
}

/// A machine's `/dev/uinput`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uinput {
    path: PathBuf,
}

impl Uinput {
    /// The uinput device at `path`: `/dev/uinput` beneath the root of the
    /// machine the test drives.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl Maker for Uinput {
    type Made = Device;

    fn make(&self, description: &Description) -> Result<Device, Error> {
        let uinput = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|source| Error::Opened {
                path: self.path.clone(),
                source,
            })?;
        Device::create(uinput.into(), description).map_err(|source| Error::Made {
            name: description.name.clone(),
            source,
        })
    }
}

/// A device of the injector's, described: its name, the virtual bus and
/// the injector's vendor.
fn described(name: &str, product: u16) -> Description {
    Description {
        name: name.to_owned(),
        bus: BUS_VIRTUAL,
        vendor: VENDOR,
        product,
        keys: Vec::new(),
        relative: Vec::new(),
        absolute: Vec::new(),
        switches: Vec::new(),
        properties: Vec::new(),
    }
}

/// The virtual pointer.
#[must_use]
pub fn pointer_description() -> Description {
    Description {
        keys: vec![BUTTON_LEFT],
        relative: vec![RELATIVE_X, RELATIVE_Y],
        ..described("atomos session driver pointer", 1)
    }
}

/// The virtual touchpad.
#[must_use]
pub fn touchpad_description() -> Description {
    let axis = |code, maximum| Axis {
        code,
        minimum: 0,
        maximum,
        resolution: TOUCHPAD_RESOLUTION,
    };
    let mut keys = vec![BUTTON_LEFT, BUTTON_TOUCH];
    keys.extend(FINGER_TOOLS);
    Description {
        keys,
        absolute: vec![
            axis(ABSOLUTE_X, TOUCHPAD_WIDTH),
            axis(ABSOLUTE_Y, TOUCHPAD_HEIGHT),
            Axis {
                code: MULTITOUCH_SLOT,
                minimum: 0,
                maximum: LAST_SLOT,
                resolution: 0,
            },
            Axis {
                code: MULTITOUCH_TRACKING_ID,
                minimum: 0,
                maximum: 65_535,
                resolution: 0,
            },
            axis(MULTITOUCH_POSITION_X, TOUCHPAD_WIDTH),
            axis(MULTITOUCH_POSITION_Y, TOUCHPAD_HEIGHT),
        ],
        properties: vec![PROPERTY_POINTER, PROPERTY_BUTTONPAD],
        ..described("atomos session driver touchpad", 2)
    }
}

/// The virtual lid.
#[must_use]
pub fn lid_description() -> Description {
    Description {
        switches: vec![SWITCH_LID],
        ..described("atomos session driver lid", 3)
    }
}

/// The keyboard's keys past L, in ascending order: Shift, the letters Z to
/// M, the full stop and the space bar, so that every letter of a name the
/// session driver types and of the harness's prose (`typing`) is typed;
/// the shell's Alt and Super (`overview`, `window-switcher`), Home and the
/// left and right arrows (`files-resize`); and the keys the apps' shortcuts
/// name that lie past L -- B, N, the comma, F10 and the arrows up and down
/// (`app-motion`).
pub const MORE_KEYS: [u16; 19] = [
    KEY_LEFT_SHIFT,
    KEY_Z,
    KEY_X,
    KEY_C,
    KEY_V,
    KEY_B,
    KEY_N,
    KEY_M,
    KEY_COMMA,
    KEY_DOT,
    KEY_LEFT_ALT,
    KEY_SPACE,
    KEY_F10,
    KEY_HOME,
    KEY_UP,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_DOWN,
    KEY_LEFT_META,
];

/// The virtual keyboard: each of its keys once, in ascending order.
#[must_use]
pub fn keyboard_description() -> Description {
    let mut keys: Vec<u16> = (KEY_ESCAPE..=KEY_L).collect();
    keys.extend(MORE_KEYS);
    Description {
        keys,
        ..described("atomos session driver keyboard", 4)
    }
}

/// The virtual placing pointer over a logical space `width` by `height`
/// pixels: each axis's values are its pixels, from 0 to the last.
#[must_use]
pub fn placing_description(width: u32, height: u32) -> Description {
    Description {
        keys: vec![BUTTON_LEFT],
        absolute: vec![
            spanning(ABSOLUTE_X, width, 0),
            spanning(ABSOLUTE_Y, height, 0),
        ],
        ..described("atomos session driver placing pointer", 5)
    }
}

/// The pen's resolution, units a millimetre: a value libinput reads its
/// tablet by, the axes' units still the screen's pixels.
pub const PEN_RESOLUTION: i32 = 4;

/// The most pressure the pen reads.
pub const PEN_PRESSURE: i32 = 4_095;

/// An axis spanning `pixels` of the logical space, a value a pixel, with
/// `resolution` units a millimetre.
fn spanning(code: u16, pixels: u32, resolution: i32) -> Axis {
    Axis {
        code,
        minimum: 0,
        maximum: i32::try_from(pixels.max(1) - 1).unwrap_or(i32::MAX),
        resolution,
    }
}

/// The virtual touch screen over a logical space `width` by `height`
/// pixels.
#[must_use]
pub fn touchscreen_description(width: u32, height: u32) -> Description {
    Description {
        keys: vec![BUTTON_TOUCH],
        absolute: vec![
            spanning(ABSOLUTE_X, width, 0),
            spanning(ABSOLUTE_Y, height, 0),
            Axis {
                code: MULTITOUCH_SLOT,
                minimum: 0,
                maximum: 1,
                resolution: 0,
            },
            Axis {
                code: MULTITOUCH_TRACKING_ID,
                minimum: 0,
                maximum: 65_535,
                resolution: 0,
            },
            spanning(MULTITOUCH_POSITION_X, width, 0),
            spanning(MULTITOUCH_POSITION_Y, height, 0),
        ],
        properties: vec![PROPERTY_DIRECT],
        ..described("atomos session driver touch screen", 6)
    }
}

/// The virtual pen over a logical space `width` by `height` pixels.
#[must_use]
pub fn pen_description(width: u32, height: u32) -> Description {
    Description {
        keys: vec![BUTTON_TOUCH, BUTTON_TOOL_PEN, BUTTON_STYLUS],
        absolute: vec![
            spanning(ABSOLUTE_X, width, PEN_RESOLUTION),
            spanning(ABSOLUTE_Y, height, PEN_RESOLUTION),
            Axis {
                code: ABSOLUTE_PRESSURE,
                minimum: 0,
                maximum: PEN_PRESSURE,
                resolution: 0,
            },
        ],
        properties: vec![PROPERTY_DIRECT],
        ..described("atomos session driver pen", 7)
    }
}

/// A finger put on the touch screen at the logical pixel `x`, `y`, as
/// touch `tracking`, in its first slot.
#[must_use]
pub fn screen_touched(tracking: i32, x: i32, y: i32) -> Vec<Event> {
    vec![
        event(Kind::Absolute, MULTITOUCH_SLOT, 0),
        event(Kind::Absolute, MULTITOUCH_TRACKING_ID, tracking),
        event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
        event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        event(Kind::Key, BUTTON_TOUCH, 1),
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
    ]
}

/// The finger on the touch screen moved to `x`, `y`.
#[must_use]
pub fn screen_touch_moved(x: i32, y: i32) -> Vec<Event> {
    vec![
        event(Kind::Absolute, MULTITOUCH_SLOT, 0),
        event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
        event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
    ]
}

/// The finger lifted off the touch screen.
#[must_use]
pub fn screen_touch_lifted() -> Vec<Event> {
    vec![
        event(Kind::Absolute, MULTITOUCH_SLOT, 0),
        event(Kind::Absolute, MULTITOUCH_TRACKING_ID, -1),
        event(Kind::Key, BUTTON_TOUCH, 0),
    ]
}

/// The pen at `x`, `y`, pressing `pressure` -- nought above the screen --,
/// its tip on the screen where `down`, near it where `near`: what changed
/// since its last frame is the kernel's to filter.
#[must_use]
pub fn pen(near: bool, down: bool, (x, y): (i32, i32), pressure: i32) -> Vec<Event> {
    vec![
        event(Kind::Key, BUTTON_TOOL_PEN, i32::from(near)),
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
        event(Kind::Absolute, ABSOLUTE_PRESSURE, pressure),
        event(Kind::Key, BUTTON_TOUCH, i32::from(down)),
    ]
}

/// An event of `kind` and `code` with `value`.
const fn event(kind: Kind, code: u16, value: i32) -> Event {
    Event { kind, code, value }
}

/// A pointer's motion by `dx` and `dy`.
#[must_use]
pub fn motion(dx: i32, dy: i32) -> Vec<Event> {
    vec![
        event(Kind::Relative, RELATIVE_X, dx),
        event(Kind::Relative, RELATIVE_Y, dy),
    ]
}

/// The `BTN_TOOL_*` key of `count` fingers, where the touchpad has one.
fn finger_tool(count: usize) -> Option<u16> {
    count
        .checked_sub(1)
        .and_then(|index| FINGER_TOOLS.get(index))
        .copied()
}

/// Fingers put on the touchpad at `places`, one a slot from the first, as
/// touches `tracking` on: the slots' positions, then the touch and the
/// count of fingers, then the first finger's place on the single-touch
/// axes, as a touchpad's kernel driver sends them. More places than the
/// touchpad has slots are left off.
#[must_use]
pub fn fingers_down(tracking: i32, places: &[(i32, i32)]) -> Vec<Event> {
    let places = &places[..places.len().min(TOUCHPAD_FINGERS)];
    let mut events = Vec::new();
    for (slot, &(x, y)) in (0..).zip(places) {
        events.extend([
            event(Kind::Absolute, MULTITOUCH_SLOT, slot),
            event(Kind::Absolute, MULTITOUCH_TRACKING_ID, tracking + slot),
            event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
            event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        ]);
    }
    events.push(event(Kind::Key, BUTTON_TOUCH, 1));
    events.extend(finger_tool(places.len()).map(|tool| event(Kind::Key, tool, 1)));
    events.extend(first_place(places));
    events
}

/// A finger put down at `place` beside the `resting` fingers already on
/// the touchpad, as touch `tracking` on the next slot: its slot's position,
/// then the count of fingers moved on by one, as a touchpad's kernel driver
/// sends a second touch; nothing where the touchpad has no slot left.
#[must_use]
pub fn finger_added(tracking: i32, resting: usize, place: (i32, i32)) -> Vec<Event> {
    let (Ok(slot), Some(tool)) = (i32::try_from(resting), finger_tool(resting + 1)) else {
        return Vec::new();
    };
    let mut events = vec![
        event(Kind::Absolute, MULTITOUCH_SLOT, slot),
        event(Kind::Absolute, MULTITOUCH_TRACKING_ID, tracking),
        event(Kind::Absolute, MULTITOUCH_POSITION_X, place.0),
        event(Kind::Absolute, MULTITOUCH_POSITION_Y, place.1),
    ];
    events.extend(finger_tool(resting).map(|was| event(Kind::Key, was, 0)));
    events.push(event(Kind::Key, tool, 1));
    events
}

/// The touchpad's surface pressed down, its one button, or let up: a
/// clickpad's click, which libinput gives a button by where the fingers
/// are.
#[must_use]
pub fn surface_pressed(pressed: bool) -> Vec<Event> {
    key(BUTTON_LEFT, pressed)
}

/// The fingers on the touchpad moved to `places`, one a slot from the
/// first.
#[must_use]
pub fn fingers_moved(places: &[(i32, i32)]) -> Vec<Event> {
    let places = &places[..places.len().min(TOUCHPAD_FINGERS)];
    let mut events = Vec::new();
    for (slot, &(x, y)) in (0..).zip(places) {
        events.extend([
            event(Kind::Absolute, MULTITOUCH_SLOT, slot),
            event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
            event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        ]);
    }
    events.extend(first_place(places));
    events
}

/// The `count` fingers on the touchpad lifted: each slot's touch ended,
/// then the touch and the count of fingers let go.
#[must_use]
pub fn fingers_up(count: usize) -> Vec<Event> {
    let count = count.min(TOUCHPAD_FINGERS);
    let mut events = Vec::new();
    for slot in (0..).take(count) {
        events.extend([
            event(Kind::Absolute, MULTITOUCH_SLOT, slot),
            event(Kind::Absolute, MULTITOUCH_TRACKING_ID, -1),
        ]);
    }
    events.push(event(Kind::Key, BUTTON_TOUCH, 0));
    events.extend(finger_tool(count).map(|tool| event(Kind::Key, tool, 0)));
    events
}

/// The first of `places` on the single-touch axes.
fn first_place(places: &[(i32, i32)]) -> Vec<Event> {
    places.first().map_or_else(Vec::new, |&(x, y)| {
        vec![
            event(Kind::Absolute, ABSOLUTE_X, x),
            event(Kind::Absolute, ABSOLUTE_Y, y),
        ]
    })
}

/// A finger put on the touchpad at `x`, `y` as touch `tracking`.
#[must_use]
pub fn touch_begun(tracking: i32, x: i32, y: i32) -> Vec<Event> {
    fingers_down(tracking, &[(x, y)])
}

/// The finger on the touchpad moved to `x`, `y`.
#[must_use]
pub fn touch_moved(x: i32, y: i32) -> Vec<Event> {
    fingers_moved(&[(x, y)])
}

/// The placing pointer put at the logical pixel `x`, `y`.
#[must_use]
pub fn placed(x: i32, y: i32) -> Vec<Event> {
    vec![
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
    ]
}

/// The key `code` pressed, or let go.
#[must_use]
pub fn key(code: u16, pressed: bool) -> Vec<Event> {
    vec![event(Kind::Key, code, i32::from(pressed))]
}

/// The finger lifted off the touchpad.
#[must_use]
pub fn touch_ended() -> Vec<Event> {
    fingers_up(1)
}

/// The lid shut, or opened.
#[must_use]
pub fn lid_switched(closed: bool) -> Vec<Event> {
    vec![event(Kind::Switch, SWITCH_LID, i32::from(closed))]
}

/// A virtual lid switch.
#[derive(Debug)]
pub struct Lid<E> {
    device: E,
}

impl<E: Emitter> Lid<E> {
    /// The lid made by `maker`, open.
    ///
    /// # Errors
    ///
    /// [`Error::Opened`] or [`Error::Made`].
    pub fn made_by(maker: &impl Maker<Made = E>) -> Result<Self, Error> {
        Ok(Self {
            device: maker.make(&lid_description())?,
        })
    }

    /// The lid shut where `closed`, opened where not.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`].
    pub fn set(&self, closed: bool) -> Result<(), Error> {
        self.device.emit(&lid_switched(closed)).map_err(Error::Sent)
    }

    /// The device's name under `/sys/class/input`.
    ///
    /// # Errors
    ///
    /// [`Error::Named`].
    pub fn system_name(&self) -> Result<String, Error> {
        self.device.system_name().map_err(Error::Named)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_syscall::uinput::{
        ABSOLUTE_PRESSURE, BUTTON_STYLUS, BUTTON_TOOL_PEN, PROPERTY_DIRECT,
    };
    use atomos_syscall::uinput::{
        ABSOLUTE_X, ABSOLUTE_Y, Axis, BUTTON_LEFT, BUTTON_TOOL_DOUBLETAP, BUTTON_TOOL_FINGER,
        BUTTON_TOOL_QUADTAP, BUTTON_TOOL_TRIPLETAP, BUTTON_TOUCH, Description, Emitter, Event,
        KEY_A, KEY_COMMA, KEY_D, KEY_DOWN, KEY_E, KEY_ENTER, KEY_F, KEY_F10, KEY_G, KEY_HOME,
        KEY_I, KEY_K, KEY_L, KEY_LEFT, KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_LEFT_SHIFT,
        KEY_M, KEY_P, KEY_Q, KEY_R, KEY_RIGHT, KEY_S, KEY_SPACE, KEY_TAB, KEY_UP, KEY_W, KEY_Z,
        Kind, MULTITOUCH_POSITION_X, MULTITOUCH_POSITION_Y, MULTITOUCH_SLOT,
        MULTITOUCH_TRACKING_ID, PROPERTY_BUTTONPAD, PROPERTY_POINTER, RELATIVE_X, SWITCH_LID,
    };
    use atomos_syscall_process::Errno;

    use super::{
        Error, Lid, MORE_KEYS, Maker, TOUCHPAD_FINGERS, TOUCHPAD_HEIGHT, TOUCHPAD_RESOLUTION,
        TOUCHPAD_WIDTH, Uinput, VENDOR, finger_added, fingers_down, fingers_moved, fingers_up, key,
        keyboard_description, lid_description, motion, placed, placing_description,
        pointer_description, surface_pressed, touch_begun, touch_ended, touch_moved,
        touchpad_description,
    };
    use super::{
        PEN_PRESSURE, PEN_RESOLUTION, pen, pen_description, screen_touch_lifted,
        screen_touch_moved, screen_touched, touchscreen_description,
    };

    /// A device that keeps what it sent.
    #[derive(Debug, Default)]
    struct Kept {
        sent: RefCell<Vec<Vec<Event>>>,
        refused: bool,
    }

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), Errno> {
            if self.refused {
                return Err(Errno::NODEV);
            }
            self.sent.borrow_mut().push(events.to_vec());
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            Ok("input42".to_owned())
        }
    }

    /// A maker of kept devices, which notes what it was asked to make.
    #[derive(Debug, Default)]
    struct Keeping {
        made: RefCell<Vec<Description>>,
        refusing: bool,
    }

    impl Maker for Keeping {
        type Made = Kept;

        fn make(&self, description: &Description) -> Result<Kept, Error> {
            self.made.borrow_mut().push(description.clone());
            Ok(Kept {
                refused: self.refusing,
                ..Kept::default()
            })
        }
    }

    #[test]
    fn the_touchpad_has_what_libinput_takes_a_touchpad_by() {
        let touchpad = touchpad_description();
        assert!(touchpad.keys.contains(&BUTTON_TOUCH));
        assert!(touchpad.keys.contains(&BUTTON_TOOL_FINGER));
        assert_eq!(touchpad.properties, [PROPERTY_POINTER, PROPERTY_BUTTONPAD]);
        let x = touchpad
            .absolute
            .iter()
            .find(|axis| axis.code == ABSOLUTE_X)
            .expect("an x axis");
        assert_eq!(
            (x.maximum, x.resolution),
            (TOUCHPAD_WIDTH, TOUCHPAD_RESOLUTION)
        );
        // 100 by 66 mm: libinput's size of a touchpad, from its resolution.
        assert_eq!(TOUCHPAD_WIDTH / TOUCHPAD_RESOLUTION, 100);
        assert_eq!(TOUCHPAD_HEIGHT / TOUCHPAD_RESOLUTION, 66);
        // A slot a finger, and the key of each count of fingers: what
        // libinput tells two, three and four fingers apart by.
        let slots = touchpad
            .absolute
            .iter()
            .find(|axis| axis.code == MULTITOUCH_SLOT)
            .expect("a slot axis");
        assert_eq!(
            usize::try_from(slots.maximum + 1).expect("a count"),
            TOUCHPAD_FINGERS
        );
        for tool in [
            BUTTON_TOOL_FINGER,
            BUTTON_TOOL_DOUBLETAP,
            BUTTON_TOOL_TRIPLETAP,
            BUTTON_TOOL_QUADTAP,
        ] {
            assert!(touchpad.keys.contains(&tool), "{tool:#x}");
        }
        assert_eq!(touchpad.relative, Vec::<u16>::new());
    }

    #[test]
    fn every_device_is_the_injector_s_on_the_virtual_bus() {
        let devices = [
            pointer_description(),
            touchpad_description(),
            lid_description(),
            keyboard_description(),
            placing_description(1_536, 864),
            touchscreen_description(1_536, 864),
            pen_description(1_536, 864),
        ];
        for device in &devices {
            assert_eq!(device.vendor, VENDOR);
            assert!(device.name.starts_with("atomos session driver "));
        }
        assert_eq!(devices.map(|device| device.product), [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(pointer_description().relative, [RELATIVE_X, 1]);
        assert_eq!(lid_description().switches, [SWITCH_LID]);
    }

    /// udev's `input_id` reads a full keyboard by the first 32 key codes
    /// but `KEY_RESERVED` (bits 1 to 31 of the key bitmap all set), and
    /// libinput takes only a device udev tags `ID_INPUT_KEYBOARD` as one.
    #[test]
    fn the_keyboard_has_what_udev_reads_a_full_keyboard_by_and_the_shell_s_keys() {
        let keyboard = keyboard_description();
        let first: u32 = keyboard
            .keys
            .iter()
            .filter(|code| **code < 32)
            .map(|code| 1_u32 << code)
            .sum();
        assert_eq!(first, 0xFFFF_FFFE);
        for code in [KEY_TAB, KEY_LEFT_ALT, KEY_LEFT_META] {
            assert!(keyboard.keys.contains(&code), "{code}");
        }
        // The keys `files-resize` types: the folder's name, Return, Ctrl+W,
        // and the grid's moves with their modifiers.
        for code in [
            KEY_F,
            KEY_I,
            KEY_L,
            KEY_E,
            KEY_S,
            KEY_G,
            KEY_R,
            KEY_D,
            KEY_ENTER,
            KEY_LEFT_CTRL,
            KEY_W,
            KEY_LEFT_SHIFT,
            KEY_HOME,
            KEY_LEFT,
            KEY_RIGHT,
        ] {
            assert!(keyboard.keys.contains(&code), "{code}");
        }
        // The keys `app-motion` presses past L; that every key a step
        // presses is among the keyboard's is that claim's own test.
        for code in [KEY_F10, KEY_K, KEY_UP, KEY_DOWN, KEY_COMMA] {
            assert!(keyboard.keys.contains(&code), "{code}");
        }
        // Each key once, in ascending order: the keys past L follow the
        // first 38 in order, and none of them is among those.
        assert!(MORE_KEYS.is_sorted_by(|before, after| before < after));
        assert!(MORE_KEYS.iter().all(|code| *code > KEY_L));
        assert_eq!(keyboard.keys.len(), 38 + MORE_KEYS.len());
        assert!(keyboard.keys.is_sorted_by(|before, after| before < after));
        // Every letter of a name the session driver types, and the space
        // between its words.
        for code in (KEY_Q..=KEY_P).chain(KEY_A..=KEY_L).chain(KEY_Z..=KEY_M) {
            assert!(keyboard.keys.contains(&code), "{code}");
        }
        assert!(keyboard.keys.contains(&KEY_SPACE));
        assert_eq!(keyboard.relative, Vec::<u16>::new());
        assert_eq!(keyboard.absolute, Vec::new());
        assert_eq!(
            key(KEY_TAB, true),
            [Event {
                kind: Kind::Key,
                code: KEY_TAB,
                value: 1
            }]
        );
        assert_eq!(key(KEY_TAB, false)[0].value, 0);
    }

    /// The touch screen is direct, its positions the screen's logical
    /// pixels on its two slots' axes and the single-touch ones; the pen is
    /// direct too, its tool, tip and lower button keys, its pressure, and
    /// axes of a resolution, as libinput takes a tablet by them.
    ///
    /// Verifies: M22.155. Technique: equivalence partitioning by device.
    /// Oracle: libinput's device classification (`INPUT_PROP_DIRECT`,
    /// `BTN_TOOL_PEN`, a tablet's resolution) and evdev's multitouch
    /// protocol B (`Documentation/input/multi-touch-protocol.rst`).
    #[test]
    fn the_touch_screen_and_the_pen_are_direct_and_span_the_screen() {
        let screen = touchscreen_description(1_536, 864);
        assert_eq!(screen.properties, [PROPERTY_DIRECT]);
        assert_eq!(screen.keys, [BUTTON_TOUCH]);
        assert_eq!(screen.absolute[0].maximum, 1_535);
        assert_eq!(screen.absolute[5].maximum, 863);
        let pen_device = pen_description(1_536, 864);
        assert_eq!(pen_device.properties, [PROPERTY_DIRECT]);
        assert_eq!(
            pen_device.keys,
            [BUTTON_TOUCH, BUTTON_TOOL_PEN, BUTTON_STYLUS]
        );
        assert_eq!(pen_device.absolute[1].resolution, PEN_RESOLUTION);
        assert_eq!(pen_device.absolute[2].maximum, PEN_PRESSURE);
        let value = |events: &[Event], code: u16| {
            events
                .iter()
                .find(|event| event.code == code && event.kind == Kind::Absolute)
                .map(|event| event.value)
        };
        let touched = screen_touched(7, 100, 200);
        assert_eq!(value(&touched, MULTITOUCH_TRACKING_ID), Some(7));
        assert_eq!(value(&touched, MULTITOUCH_POSITION_X), Some(100));
        assert_eq!(value(&screen_touch_moved(110, 210), ABSOLUTE_Y), Some(210));
        assert_eq!(
            value(&screen_touch_lifted(), MULTITOUCH_TRACKING_ID),
            Some(-1)
        );
        let drawn = pen(true, true, (300, 400), 2_000);
        assert_eq!(value(&drawn, ABSOLUTE_PRESSURE), Some(2_000));
        assert_eq!(
            drawn
                .iter()
                .filter(|event| event.kind == Kind::Key)
                .map(|event| (event.code, event.value))
                .collect::<Vec<_>>(),
            [(BUTTON_TOOL_PEN, 1), (BUTTON_TOUCH, 1)]
        );
        assert_eq!(pen(false, false, (0, 0), 0)[0].value, 0);
    }

    /// The placing pointer's axes run from the first logical pixel to the
    /// last, so that libinput's `(value - minimum) * width / (maximum -
    /// minimum + 1)` is the value itself: a value a pixel. It has no
    /// relative axis, and no touch, so that udev takes it as a mouse.
    #[test]
    fn the_placing_pointer_s_values_are_the_screen_s_logical_pixels() {
        let placing = placing_description(1_536, 864);
        assert_eq!(placing.keys, [BUTTON_LEFT]);
        assert_eq!(placing.relative, Vec::<u16>::new());
        assert_eq!(
            placing.absolute,
            [
                Axis {
                    code: ABSOLUTE_X,
                    minimum: 0,
                    maximum: 1_535,
                    resolution: 0
                },
                Axis {
                    code: ABSOLUTE_Y,
                    minimum: 0,
                    maximum: 863,
                    resolution: 0
                }
            ]
        );
        // A space of no pixels is held to one.
        assert_eq!(placing_description(0, 0).absolute[0].maximum, 0);
        assert_eq!(
            placed(767, 216),
            [
                Event {
                    kind: Kind::Absolute,
                    code: ABSOLUTE_X,
                    value: 767
                },
                Event {
                    kind: Kind::Absolute,
                    code: ABSOLUTE_Y,
                    value: 216
                }
            ]
        );
    }

    #[test]
    fn a_touch_begins_moves_and_ends_on_one_slot() {
        let begun = touch_begun(7, 600, 400);
        assert_eq!(begun[0].code, MULTITOUCH_SLOT);
        assert_eq!(begun[1].value, 7);
        assert!(
            begun
                .iter()
                .any(|event| event.code == BUTTON_TOUCH && event.value == 1)
        );
        assert!(
            begun
                .iter()
                .any(|event| event.code == BUTTON_TOOL_FINGER && event.value == 1)
        );
        let moved = touch_moved(610, 400);
        assert_eq!(
            moved.iter().map(|event| event.value).collect::<Vec<_>>(),
            [0, 610, 400, 610, 400]
        );
        let ended = touch_ended();
        assert_eq!(
            ended.iter().map(|event| event.value).collect::<Vec<_>>(),
            [0, -1, 0, 0]
        );
        assert!(ended.iter().all(|event| event.kind != Kind::Relative));
        assert_eq!(
            motion(3, -2).iter().map(|event| event.value).sum::<i32>(),
            1
        );
    }

    /// Three fingers down, moved and lifted: a slot and a touch each, the
    /// count of fingers by `BTN_TOOL_TRIPLETAP`, the first finger on the
    /// single-touch axes -- as a touchpad's kernel driver frames them
    /// (`Documentation/input/multi-touch-protocol.rst`, protocol B).
    ///
    /// Verifies: M22.425. Technique: example. Oracle: the kernel's
    /// multi-touch protocol B.
    #[test]
    fn three_fingers_go_down_move_and_lift_each_on_its_slot() {
        let places = [(100, 200), (300, 200), (500, 200)];
        let down = fingers_down(10, &places);
        let of = |events: &[Event], code: u16| -> Vec<i32> {
            events
                .iter()
                .filter(|event| event.code == code && event.kind != Kind::Key)
                .map(|event| event.value)
                .collect()
        };
        assert_eq!(of(&down, MULTITOUCH_SLOT), [0, 1, 2]);
        assert_eq!(of(&down, MULTITOUCH_TRACKING_ID), [10, 11, 12]);
        assert_eq!(of(&down, MULTITOUCH_POSITION_X), [100, 300, 500]);
        assert_eq!(of(&down, ABSOLUTE_X), [100]);
        let keys = |events: &[Event]| -> Vec<(u16, i32)> {
            events
                .iter()
                .filter(|event| event.kind == Kind::Key)
                .map(|event| (event.code, event.value))
                .collect()
        };
        assert_eq!(keys(&down), [(BUTTON_TOUCH, 1), (BUTTON_TOOL_TRIPLETAP, 1)]);
        let moved = fingers_moved(&[(110, 210), (310, 210), (510, 210)]);
        assert_eq!(of(&moved, MULTITOUCH_POSITION_Y), [210, 210, 210]);
        assert_eq!(keys(&moved), []);
        let up = fingers_up(3);
        assert_eq!(of(&up, MULTITOUCH_TRACKING_ID), [-1, -1, -1]);
        assert_eq!(keys(&up), [(BUTTON_TOUCH, 0), (BUTTON_TOOL_TRIPLETAP, 0)]);
        // Four is the most: a fifth finger is left off, and no count of
        // fingers the touchpad has not is said.
        let five = [(0, 0); 5];
        assert_eq!(of(&fingers_down(0, &five), MULTITOUCH_SLOT), [0, 1, 2, 3]);
        assert_eq!(
            keys(&fingers_down(0, &five)),
            [(BUTTON_TOUCH, 1), (BUTTON_TOOL_QUADTAP, 1)]
        );
        assert_eq!(keys(&fingers_up(0)), [(BUTTON_TOUCH, 0)]);
        assert_eq!(fingers_moved(&[]), []);
    }

    /// Verifies: M22.739. Technique: partition. Oracle: the kernel's
    /// multi-touch protocol B.
    ///
    /// A thumb resting, then a finger beside it, then the surface pressed:
    /// the second touch on its own slot and the count of fingers moved on
    /// from one to two, as a clickpad's driver tells it; a first finger,
    /// and none past the last slot.
    #[test]
    fn a_finger_added_beside_a_resting_thumb_takes_the_next_slot() {
        let added = finger_added(7, 1, (700, 300));
        assert_eq!(
            added,
            [
                Event {
                    kind: Kind::Absolute,
                    code: MULTITOUCH_SLOT,
                    value: 1,
                },
                Event {
                    kind: Kind::Absolute,
                    code: MULTITOUCH_TRACKING_ID,
                    value: 7,
                },
                Event {
                    kind: Kind::Absolute,
                    code: MULTITOUCH_POSITION_X,
                    value: 700,
                },
                Event {
                    kind: Kind::Absolute,
                    code: MULTITOUCH_POSITION_Y,
                    value: 300,
                },
                Event {
                    kind: Kind::Key,
                    code: BUTTON_TOOL_FINGER,
                    value: 0,
                },
                Event {
                    kind: Kind::Key,
                    code: BUTTON_TOOL_DOUBLETAP,
                    value: 1,
                },
            ]
        );
        // The first finger has no count before it to let go of.
        let first = finger_added(0, 0, (1, 2));
        assert_eq!(
            first.last(),
            Some(&Event {
                kind: Kind::Key,
                code: BUTTON_TOOL_FINGER,
                value: 1,
            })
        );
        assert_eq!(first.len(), 5);
        // Four fingers fill the touchpad: a fifth is not put down.
        assert_eq!(finger_added(0, TOUCHPAD_FINGERS, (1, 2)), []);
        // The surface is the touchpad's one button.
        assert_eq!(
            surface_pressed(true),
            [Event {
                kind: Kind::Key,
                code: BUTTON_LEFT,
                value: 1,
            }]
        );
        assert_eq!(surface_pressed(false)[0].value, 0);
    }

    #[test]
    fn a_lid_says_shut_with_one_and_open_with_nought() {
        let maker = Keeping::default();
        let lid = Lid::made_by(&maker).expect("made");
        assert_eq!(maker.made.borrow()[0], lid_description());
        lid.set(true).expect("shut");
        lid.set(false).expect("opened");
        let sent = lid.device.sent.borrow();
        assert_eq!(
            sent.iter()
                .map(|events| events[0].value)
                .collect::<Vec<_>>(),
            [1, 0]
        );
        assert_eq!(sent[0][0].kind, Kind::Switch);
        assert_eq!(lid.system_name().expect("named"), "input42");
        let refusing = Keeping {
            refusing: true,
            ..Keeping::default()
        };
        let refused = Lid::made_by(&refusing).expect("made");
        assert!(matches!(refused.set(true), Err(Error::Sent(Errno::NODEV))));
    }

    #[test]
    fn a_machine_without_uinput_says_which_file_it_lacks() {
        let directory = tempfile::tempdir().expect("a directory");
        let uinput = directory.path().join("uinput");
        let missing = Uinput::at(&uinput)
            .make(&lid_description())
            .expect_err("no uinput");
        assert_eq!(
            missing.to_string(),
            format!("{} could not be opened", uinput.display())
        );
        // A file that is no uinput device opens, and the kernel refuses
        // the first request made of it.
        std::fs::write(&uinput, "").expect("written");
        let refused = Uinput::at(&uinput)
            .make(&lid_description())
            .expect_err("no device");
        assert!(matches!(
            refused,
            Error::Made {
                source: Errno::NOTTY,
                ..
            }
        ));
        assert_eq!(
            refused.to_string(),
            "the virtual device \"atomos session driver lid\" was not made"
        );
        assert_eq!(
            Error::Named(Errno::NOTTY).to_string(),
            "the virtual device's name in sysfs was not read"
        );
        assert_eq!(Error::Sent(Errno::IO).to_string(), "an event was not sent");
    }
}
