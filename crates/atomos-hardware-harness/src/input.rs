// SPDX-License-Identifier: Apache-2.0

//! The injector: virtual input devices a claim drives the machine with,
//! made through `/dev/uinput` by `atomos-syscall`'s requests (roadmap
//! M22.102's injector, taken on hardware by M22.33; decision 0263).
//!
//! - a **pointer**, a mouse of two relative axes and a left button;
//! - a **touchpad**, which udev's `input_id` and libinput take as one: one
//!   finger's position on absolute axes with a resolution -- 100 by 66 mm
//!   at 12 units a millimetre -- multitouch's slot and tracking id,
//!   `BTN_TOUCH` and `BTN_TOOL_FINGER`, and the pointer and buttonpad
//!   properties, so that its events go through libinput's touchpad path
//!   (its acceleration, its hysteresis and its palm and thumb checks);
//! - a **keyboard**, the key codes from Escape to L -- the first 32,
//!   Escape to S, Tab among them, which udev's `input_id` reads a full
//!   keyboard by, so that libinput takes it as one, and Return, the left
//!   Ctrl and the letters D, F, G and L above them -- the left Shift, Alt
//!   and Super keys, Home and the left and right arrows; it has no
//!   autorepeat (`EV_REP`), so that a key held is pressed once;
//! - a **placing pointer**, a mouse whose two axes are absolute and span
//!   the screen's logical space unit by unit, and a left button: libinput
//!   maps an absolute pointer's axis onto the space it is given --
//!   `(value - minimum) * width / (maximum - minimum + 1)` --, so that a
//!   value is a logical pixel exactly, as a virtual machine's tablet is
//!   read, with no acceleration between the claim and the screen;
//! - a **lid**, a switch, which udev tags as a power switch and logind
//!   reads as the machine's lid.
//!
//! A device is made by a [`Maker`] and sends through an [`Emitter`]: on the
//! machine, `/dev/uinput` under the machine's root ([`Uinput`]) and
//! `atomos-syscall`'s device; in a test, a recorder of what was sent.
//! Only root opens `/dev/uinput`. A device is taken away when its value is
//! dropped, and the kernel takes it away when the program ends however it
//! ends: no virtual device outlives a run. Nothing of this is in an image.

use std::path::PathBuf;

use atomos_syscall::uinput::{
    ABSOLUTE_X, ABSOLUTE_Y, Axis, BUS_VIRTUAL, BUTTON_LEFT, BUTTON_TOOL_FINGER, BUTTON_TOUCH,
    Description, Device, Event, KEY_ESCAPE, KEY_HOME, KEY_L, KEY_LEFT, KEY_LEFT_ALT, KEY_LEFT_META,
    KEY_LEFT_SHIFT, KEY_RIGHT, Kind, MULTITOUCH_POSITION_X, MULTITOUCH_POSITION_Y, MULTITOUCH_SLOT,
    MULTITOUCH_TRACKING_ID, PROPERTY_BUTTONPAD, PROPERTY_POINTER, RELATIVE_X, RELATIVE_Y,
    SWITCH_LID,
};
use atomos_syscall_process::Errno;

use crate::machine::Machine;

/// The vendor number the harness's devices carry: none a real device has
/// on the virtual bus.
pub const VENDOR: u16 = 0xa705;

/// The touchpad's width in its units: 100 mm at [`TOUCHPAD_RESOLUTION`].
pub const TOUCHPAD_WIDTH: i32 = 1_200;

/// The touchpad's height in its units: 66 mm.
pub const TOUCHPAD_HEIGHT: i32 = 800;

/// The touchpad's units a millimetre.
pub const TOUCHPAD_RESOLUTION: i32 = 12;

/// Why a device was not made or did not send.
#[derive(Debug, thiserror::Error)]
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

/// What a device sends through.
pub trait Emitter {
    /// `events`, then the end of their frame.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`].
    fn emit(&self, events: &[Event]) -> Result<(), Error>;

    /// The device's name under `/sys/class/input`, `inputN`.
    ///
    /// # Errors
    ///
    /// [`Error::Named`].
    fn system_name(&self) -> Result<String, Error>;
}

/// The machine's `/dev/uinput`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uinput {
    path: PathBuf,
}

impl Uinput {
    /// The `/dev/uinput` of `machine`.
    #[must_use]
    pub fn of(machine: &Machine) -> Self {
        Self {
            path: machine.path("/dev/uinput"),
        }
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

impl Emitter for Device {
    fn emit(&self, events: &[Event]) -> Result<(), Error> {
        Self::emit(self, events).map_err(Error::Sent)
    }

    fn system_name(&self) -> Result<String, Error> {
        Self::system_name(self).map_err(Error::Named)
    }
}

/// A device of the harness's, described: its name, the virtual bus and the
/// harness's vendor.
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
        ..described("atomos hardware harness pointer", 1)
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
    Description {
        keys: vec![BUTTON_LEFT, BUTTON_TOOL_FINGER, BUTTON_TOUCH],
        absolute: vec![
            axis(ABSOLUTE_X, TOUCHPAD_WIDTH),
            axis(ABSOLUTE_Y, TOUCHPAD_HEIGHT),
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
            axis(MULTITOUCH_POSITION_X, TOUCHPAD_WIDTH),
            axis(MULTITOUCH_POSITION_Y, TOUCHPAD_HEIGHT),
        ],
        properties: vec![PROPERTY_POINTER, PROPERTY_BUTTONPAD],
        ..described("atomos hardware harness touchpad", 2)
    }
}

/// The virtual lid.
#[must_use]
pub fn lid_description() -> Description {
    Description {
        switches: vec![SWITCH_LID],
        ..described("atomos hardware harness lid", 3)
    }
}

/// The virtual keyboard.
#[must_use]
pub fn keyboard_description() -> Description {
    let mut keys: Vec<u16> = (KEY_ESCAPE..=KEY_L).collect();
    keys.extend([
        KEY_LEFT_SHIFT,
        KEY_LEFT_ALT,
        KEY_HOME,
        KEY_LEFT,
        KEY_RIGHT,
        KEY_LEFT_META,
    ]);
    Description {
        keys,
        ..described("atomos hardware harness keyboard", 4)
    }
}

/// The virtual placing pointer over a logical space `width` by `height`
/// pixels: each axis's values are its pixels, from 0 to the last.
#[must_use]
pub fn placing_description(width: u32, height: u32) -> Description {
    let axis = |code, pixels: u32| Axis {
        code,
        minimum: 0,
        maximum: i32::try_from(pixels.max(1) - 1).unwrap_or(i32::MAX),
        resolution: 0,
    };
    Description {
        keys: vec![BUTTON_LEFT],
        absolute: vec![axis(ABSOLUTE_X, width), axis(ABSOLUTE_Y, height)],
        ..described("atomos hardware harness placing pointer", 5)
    }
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

/// A finger put on the touchpad at `x`, `y` as touch `tracking`.
#[must_use]
pub fn touch_begun(tracking: i32, x: i32, y: i32) -> Vec<Event> {
    vec![
        event(Kind::Absolute, MULTITOUCH_SLOT, 0),
        event(Kind::Absolute, MULTITOUCH_TRACKING_ID, tracking),
        event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
        event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        event(Kind::Key, BUTTON_TOUCH, 1),
        event(Kind::Key, BUTTON_TOOL_FINGER, 1),
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
    ]
}

/// The finger on the touchpad moved to `x`, `y`.
#[must_use]
pub fn touch_moved(x: i32, y: i32) -> Vec<Event> {
    vec![
        event(Kind::Absolute, MULTITOUCH_POSITION_X, x),
        event(Kind::Absolute, MULTITOUCH_POSITION_Y, y),
        event(Kind::Absolute, ABSOLUTE_X, x),
        event(Kind::Absolute, ABSOLUTE_Y, y),
    ]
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
    vec![
        event(Kind::Absolute, MULTITOUCH_TRACKING_ID, -1),
        event(Kind::Key, BUTTON_TOUCH, 0),
        event(Kind::Key, BUTTON_TOOL_FINGER, 0),
    ]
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
        self.device.emit(&lid_switched(closed))
    }

    /// The device's name under `/sys/class/input`.
    ///
    /// # Errors
    ///
    /// [`Error::Named`].
    pub fn system_name(&self) -> Result<String, Error> {
        self.device.system_name()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_syscall::uinput::{
        ABSOLUTE_X, ABSOLUTE_Y, Axis, BUTTON_LEFT, BUTTON_TOOL_FINGER, BUTTON_TOUCH, Description,
        Event, KEY_D, KEY_E, KEY_ENTER, KEY_F, KEY_G, KEY_HOME, KEY_I, KEY_L, KEY_LEFT,
        KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_R, KEY_RIGHT, KEY_S,
        KEY_TAB, KEY_W, Kind, MULTITOUCH_SLOT, PROPERTY_BUTTONPAD, PROPERTY_POINTER, RELATIVE_X,
        SWITCH_LID,
    };
    use atomos_syscall_process::Errno;

    use super::{
        Emitter, Error, Lid, Maker, TOUCHPAD_HEIGHT, TOUCHPAD_RESOLUTION, TOUCHPAD_WIDTH, Uinput,
        VENDOR, key, keyboard_description, lid_description, motion, placed, placing_description,
        pointer_description, touch_begun, touch_ended, touch_moved, touchpad_description,
    };
    use crate::machine::Machine;

    /// A device that keeps what it sent.
    #[derive(Debug, Default)]
    struct Kept {
        sent: RefCell<Vec<Vec<Event>>>,
        refused: bool,
    }

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), Error> {
            if self.refused {
                return Err(Error::Sent(Errno::NODEV));
            }
            self.sent.borrow_mut().push(events.to_vec());
            Ok(())
        }

        fn system_name(&self) -> Result<String, Error> {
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
        assert!(
            touchpad
                .absolute
                .iter()
                .any(|axis| axis.code == MULTITOUCH_SLOT)
        );
        assert_eq!(touchpad.relative, Vec::<u16>::new());
    }

    #[test]
    fn every_device_is_the_harness_s_on_the_virtual_bus() {
        let devices = [
            pointer_description(),
            touchpad_description(),
            lid_description(),
            keyboard_description(),
            placing_description(1_536, 864),
        ];
        for device in &devices {
            assert_eq!(device.vendor, VENDOR);
            assert!(device.name.starts_with("atomos hardware harness "));
        }
        assert_eq!(devices.map(|device| device.product), [1, 2, 3, 4, 5]);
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
        let moved = touch_moved(610, 400);
        assert_eq!(
            moved.iter().map(|event| event.value).collect::<Vec<_>>(),
            [610, 400, 610, 400]
        );
        let ended = touch_ended();
        assert_eq!(ended[0].value, -1);
        assert!(ended.iter().all(|event| event.kind != Kind::Relative));
        assert_eq!(
            motion(3, -2).iter().map(|event| event.value).sum::<i32>(),
            1
        );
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
        let machine = Machine::under(directory.path());
        let missing = Uinput::of(&machine)
            .make(&lid_description())
            .expect_err("no uinput");
        assert_eq!(
            missing.to_string(),
            format!(
                "{} could not be opened",
                machine.path("/dev/uinput").display()
            )
        );
        // A file that is no uinput device opens, and the kernel refuses
        // the first request made of it.
        std::fs::create_dir_all(machine.path("/dev")).expect("laid out");
        std::fs::write(machine.path("/dev/uinput"), "").expect("written");
        let refused = Uinput::of(&machine)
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
            "the virtual device \"atomos hardware harness lid\" was not made"
        );
        assert_eq!(
            Error::Named(Errno::NOTTY).to_string(),
            "the virtual device's name in sysfs was not read"
        );
        assert_eq!(Error::Sent(Errno::IO).to_string(), "an event was not sent");
    }
}
