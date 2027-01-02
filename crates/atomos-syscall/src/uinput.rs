// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI headers `linux/uinput.h` and `linux/input.h`
//! and its documentation of them, `Documentation/input/uinput.rst` (Linux
//! 6.12).
//!
//! Virtual input devices through uinput: a device described -- its name and
//! identity, the keys and buttons, axes, switches and properties it has --
//! made by an open of `/dev/uinput`, the events it sends written to it, and
//! the device taken away when its value is dropped.
//!
//! A device is made as the kernel's documentation says: each capability set
//! with its `UI_SET_*BIT` request, each absolute axis's range and resolution
//! with `UI_ABS_SETUP`, the name and identity with `UI_DEV_SETUP`, then
//! `UI_DEV_CREATE`. An event type is set where the device has a code of it;
//! `EV_SYN` the kernel sets for every device itself. Only root opens
//! `/dev/uinput` on a Debian machine: a virtual device is a test's tool,
//! never the product's (the hardware test harness, decision 0263).
//!
//! The constants are named for what they are, beside the name `input.h`
//! gives each.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use crate::raw;

/// `SYN_REPORT`: the end of a frame of events.
pub(crate) const SYNCHRONISATION_REPORT: u16 = 0;
/// `REL_X`.
pub const RELATIVE_X: u16 = 0x00;
/// `REL_Y`.
pub const RELATIVE_Y: u16 = 0x01;
/// `REL_WHEEL`: a mouse's wheel, a step a notch, away from the person
/// positive.
pub const RELATIVE_WHEEL: u16 = 0x08;
/// `ABS_X`.
pub const ABSOLUTE_X: u16 = 0x00;
/// `ABS_Y`.
pub const ABSOLUTE_Y: u16 = 0x01;
/// `ABS_PRESSURE`: how hard a pen presses.
pub const ABSOLUTE_PRESSURE: u16 = 0x18;
/// `ABS_MT_SLOT`: the touch the events after it are of.
pub const MULTITOUCH_SLOT: u16 = 0x2f;
/// `ABS_MT_POSITION_X`.
pub const MULTITOUCH_POSITION_X: u16 = 0x35;
/// `ABS_MT_POSITION_Y`.
pub const MULTITOUCH_POSITION_Y: u16 = 0x36;
/// `ABS_MT_TRACKING_ID`: a touch's identity, -1 where it ended.
pub const MULTITOUCH_TRACKING_ID: u16 = 0x39;
/// `KEY_ESC`, the first key code after `KEY_RESERVED`.
pub const KEY_ESCAPE: u16 = 1;
/// `KEY_S`, the last of the first 32 key codes: a device that has every
/// one of them but `KEY_RESERVED` is a full keyboard to udev's `input_id`.
pub const KEY_S: u16 = 31;
/// `KEY_1`, the digit one of the row above the letters.
pub const KEY_1: u16 = 2;
/// `KEY_2`, the digit two above the letters.
pub const KEY_2: u16 = 3;
/// `KEY_3`.
pub const KEY_3: u16 = 4;
/// `KEY_4`.
pub const KEY_4: u16 = 5;
/// `KEY_TAB`.
pub const KEY_TAB: u16 = 15;
/// `KEY_Q`: the first letter of the keyboard's top row.
pub const KEY_Q: u16 = 16;
/// `KEY_W`.
pub const KEY_W: u16 = 17;
/// `KEY_E`.
pub const KEY_E: u16 = 18;
/// `KEY_R`.
pub const KEY_R: u16 = 19;
/// `KEY_T`.
pub const KEY_T: u16 = 20;
/// `KEY_Y`.
pub const KEY_Y: u16 = 21;
/// `KEY_U`.
pub const KEY_U: u16 = 22;
/// `KEY_I`.
pub const KEY_I: u16 = 23;
/// `KEY_O`.
pub const KEY_O: u16 = 24;
/// `KEY_P`: the last letter of the top row.
pub const KEY_P: u16 = 25;
/// `KEY_ENTER`: the Return key.
pub const KEY_ENTER: u16 = 28;
/// `KEY_LEFTCTRL`.
pub const KEY_LEFT_CTRL: u16 = 29;
/// `KEY_A`: the first letter of the middle row.
pub const KEY_A: u16 = 30;
/// `KEY_D`.
pub const KEY_D: u16 = 32;
/// `KEY_F`.
pub const KEY_F: u16 = 33;
/// `KEY_G`.
pub const KEY_G: u16 = 34;
/// `KEY_H`.
pub const KEY_H: u16 = 35;
/// `KEY_J`.
pub const KEY_J: u16 = 36;
/// `KEY_K`.
pub const KEY_K: u16 = 37;
/// `KEY_L`.
pub const KEY_L: u16 = 38;
/// `KEY_LEFTSHIFT`.
pub const KEY_LEFT_SHIFT: u16 = 42;
/// `KEY_Z`: the first letter of the bottom row.
pub const KEY_Z: u16 = 44;
/// `KEY_X`.
pub const KEY_X: u16 = 45;
/// `KEY_C`.
pub const KEY_C: u16 = 46;
/// `KEY_V`.
pub const KEY_V: u16 = 47;
/// `KEY_B`.
pub const KEY_B: u16 = 48;
/// `KEY_N`.
pub const KEY_N: u16 = 49;
/// `KEY_M`: the last letter of the bottom row.
pub const KEY_M: u16 = 50;
/// `KEY_COMMA`.
pub const KEY_COMMA: u16 = 51;
/// `KEY_DOT`: the full stop.
pub const KEY_DOT: u16 = 52;
/// `KEY_LEFTALT`.
pub const KEY_LEFT_ALT: u16 = 56;
/// `KEY_SPACE`: the space bar.
pub const KEY_SPACE: u16 = 57;
/// `KEY_F10`.
pub const KEY_F10: u16 = 68;
/// `KEY_HOME`.
pub const KEY_HOME: u16 = 102;
/// `KEY_UP`: the arrow.
pub const KEY_UP: u16 = 103;
/// `KEY_LEFT`: the arrow.
pub const KEY_LEFT: u16 = 105;
/// `KEY_RIGHT`: the arrow.
pub const KEY_RIGHT: u16 = 106;
/// `KEY_DOWN`: the arrow.
pub const KEY_DOWN: u16 = 108;
/// `KEY_LEFTMETA`: the left Super key.
pub const KEY_LEFT_META: u16 = 125;
/// `BTN_LEFT`.
pub const BUTTON_LEFT: u16 = 0x110;
/// `BTN_RIGHT`.
pub const BUTTON_RIGHT: u16 = 0x111;
/// `BTN_MIDDLE`.
pub const BUTTON_MIDDLE: u16 = 0x112;
/// `BTN_TOOL_PEN`: a pen near a tablet.
pub const BUTTON_TOOL_PEN: u16 = 0x140;
/// `BTN_STYLUS`: a pen's lower button.
pub const BUTTON_STYLUS: u16 = 0x14b;
/// `BTN_TOOL_FINGER`: one finger on a touchpad.
pub const BUTTON_TOOL_FINGER: u16 = 0x145;
/// `BTN_TOOL_DOUBLETAP`: two fingers on a touchpad.
pub const BUTTON_TOOL_DOUBLETAP: u16 = 0x14d;
/// `BTN_TOOL_TRIPLETAP`: three fingers on a touchpad.
pub const BUTTON_TOOL_TRIPLETAP: u16 = 0x14e;
/// `BTN_TOOL_QUADTAP`: four fingers on a touchpad.
pub const BUTTON_TOOL_QUADTAP: u16 = 0x14f;
/// `BTN_TOUCH`: something touches the surface.
pub const BUTTON_TOUCH: u16 = 0x14a;
/// `SW_LID`: the lid is shut.
pub const SWITCH_LID: u16 = 0x00;
/// `INPUT_PROP_POINTER`: a device that moves a pointer, not a screen.
pub const PROPERTY_POINTER: u16 = 0x00;
/// `INPUT_PROP_DIRECT`: a device on a screen, touched where it shows.
pub const PROPERTY_DIRECT: u16 = 0x01;
/// `INPUT_PROP_BUTTONPAD`: a touchpad whose surface is its button.
pub const PROPERTY_BUTTONPAD: u16 = 0x02;
/// `BUS_VIRTUAL`.
pub const BUS_VIRTUAL: u16 = 0x06;

/// An event's type, `EV_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `EV_SYN`.
    Synchronisation,
    /// `EV_KEY`: keys and buttons.
    Key,
    /// `EV_REL`: relative axes.
    Relative,
    /// `EV_ABS`: absolute axes.
    Absolute,
    /// `EV_SW`: switches.
    Switch,
}

impl Kind {
    /// The type's number, as `input.h` gives it.
    #[must_use]
    pub(crate) const fn number(self) -> u16 {
        match self {
            Self::Synchronisation => 0x00,
            Self::Key => 0x01,
            Self::Relative => 0x02,
            Self::Absolute => 0x03,
            Self::Switch => 0x05,
        }
    }
}

/// An absolute axis: its code, its range and its resolution -- units a
/// millimetre for a touchpad's position, which libinput needs to know its
/// size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Axis {
    /// `ABS_*`.
    pub code: u16,
    /// Its least value.
    pub minimum: i32,
    /// Its greatest value.
    pub maximum: i32,
    /// Units a millimetre.
    pub resolution: i32,
}

/// A device described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// Its name, at most 79 bytes, without a NUL.
    pub name: String,
    /// `BUS_*`.
    pub bus: u16,
    /// Its vendor's number.
    pub vendor: u16,
    /// Its product's number.
    pub product: u16,
    /// The keys and buttons it has, `KEY_*` and `BTN_*`.
    pub keys: Vec<u16>,
    /// Its relative axes, `REL_*`.
    pub relative: Vec<u16>,
    /// Its absolute axes.
    pub absolute: Vec<Axis>,
    /// Its switches, `SW_*`.
    pub switches: Vec<u16>,
    /// Its properties, `INPUT_PROP_*`.
    pub properties: Vec<u16>,
}

/// An event the device sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// Its type.
    pub kind: Kind,
    /// Its code within the type.
    pub code: u16,
    /// Its value: a key's 1 or 0, an axis's position or step, a switch's
    /// state.
    pub value: i32,
}

/// The size of `struct input_event` on a 64-bit machine: a `struct
/// timeval` of two 64-bit integers, the type, the code and the value.
pub(crate) const EVENT_SIZE: usize = 24;

impl Event {
    /// The end of a frame of events.
    pub(crate) const REPORT: Self = Self {
        kind: Kind::Synchronisation,
        code: SYNCHRONISATION_REPORT,
        value: 0,
    };

    /// The event as `struct input_event`'s bytes. Its time is zero: the
    /// kernel stamps an event as it hands it on, whatever a writer sets.
    #[must_use]
    pub(crate) fn bytes(self) -> [u8; EVENT_SIZE] {
        let mut bytes = [0; EVENT_SIZE];
        bytes[16..18].copy_from_slice(&self.kind.number().to_ne_bytes());
        bytes[18..20].copy_from_slice(&self.code.to_ne_bytes());
        bytes[20..24].copy_from_slice(&self.value.to_ne_bytes());
        bytes
    }
}

/// A request made of `/dev/uinput` to make a device.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Request {
    /// A capability set: the `UI_SET_*BIT` request and the bit.
    Bit(libc::Ioctl, u16),
    /// An absolute axis's range.
    Absolute(raw::uinput::AbsoluteSetup),
    /// The name and identity.
    Setup(raw::uinput::Setup),
    /// The device made.
    Create,
}

/// The requests that make the device `description` describes, in the
/// order the kernel's documentation makes them.
fn requests(description: &Description) -> Result<Vec<Request>, Errno> {
    let name = description.name.as_bytes();
    if name.len() >= raw::uinput::NAME_SIZE || name.contains(&0) {
        return Err(Errno::INVAL);
    }
    let mut requests = Vec::new();
    let mut kind = |kind: Kind, request: libc::Ioctl, codes: &[u16]| {
        if !codes.is_empty() {
            requests.push(Request::Bit(raw::uinput::SET_EVENT_BIT, kind.number()));
            requests.extend(codes.iter().map(|code| Request::Bit(request, *code)));
        }
    };
    kind(Kind::Key, raw::uinput::SET_KEY_BIT, &description.keys);
    kind(
        Kind::Relative,
        raw::uinput::SET_RELATIVE_BIT,
        &description.relative,
    );
    let absolute: Vec<u16> = description.absolute.iter().map(|axis| axis.code).collect();
    kind(Kind::Absolute, raw::uinput::SET_ABSOLUTE_BIT, &absolute);
    kind(
        Kind::Switch,
        raw::uinput::SET_SWITCH_BIT,
        &description.switches,
    );
    requests.extend(
        description
            .properties
            .iter()
            .map(|property| Request::Bit(raw::uinput::SET_PROPERTY_BIT, *property)),
    );
    requests.extend(description.absolute.iter().map(|axis| {
        Request::Absolute(raw::uinput::AbsoluteSetup {
            code: axis.code,
            absinfo: raw::uinput::AbsoluteInformation {
                minimum: axis.minimum,
                maximum: axis.maximum,
                resolution: axis.resolution,
                ..raw::uinput::AbsoluteInformation::default()
            },
        })
    }));
    let mut setup = raw::uinput::Setup {
        id: raw::uinput::Id {
            bustype: description.bus,
            vendor: description.vendor,
            product: description.product,
            version: 1,
        },
        name: [0; raw::uinput::NAME_SIZE],
        ff_effects_max: 0,
    };
    for (place, &byte) in setup.name.iter_mut().zip(name) {
        *place = byte;
    }
    requests.push(Request::Setup(setup));
    requests.push(Request::Create);
    Ok(requests)
}

/// `request` made of the open of `/dev/uinput` `device`.
fn made(device: BorrowedFd<'_>, request: &Request) -> Result<(), Errno> {
    match request {
        Request::Bit(kind, bit) => raw::uinput::set_bit(device, *kind, *bit),
        Request::Absolute(setup) => raw::uinput::absolute_setup(device, setup),
        Request::Setup(setup) => raw::uinput::device_setup(device, setup),
        Request::Create => raw::uinput::device_request(device, raw::uinput::DEVICE_CREATE),
    }
}

/// A virtual device, taken away when dropped.
#[derive(Debug)]
pub struct Device {
    uinput: File,
}

impl Device {
    /// The device `description` describes, made by `uinput`, an open of
    /// `/dev/uinput` for reading and writing.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a name too long or holding a NUL, and what the
    /// kernel answered to the first request it refused: [`Errno::NOTTY`]
    /// for a file that is no uinput device, [`Errno::INVAL`] for an axis
    /// whose range is empty.
    pub fn create(uinput: OwnedFd, description: &Description) -> Result<Self, Errno> {
        Self::created(uinput, description, made)
    }

    /// The device made by `uinput`, each of its requests made by `ask`.
    fn created(
        uinput: OwnedFd,
        description: &Description,
        mut ask: impl FnMut(BorrowedFd<'_>, &Request) -> Result<(), Errno>,
    ) -> Result<Self, Errno> {
        for request in requests(description)? {
            ask(uinput.as_fd(), &request)?;
        }
        Ok(Self {
            uinput: File::from(uinput),
        })
    }
}

/// What a virtual device sends through: a [`Device`] the kernel made, or
/// a test's recorder of what it was sent, which the injector's callers take
/// alike (decision 0263).
pub trait Emitter {
    /// `events` sent, then the end of their frame (`SYN_REPORT`).
    ///
    /// # Errors
    ///
    /// What refused them.
    fn emit(&self, events: &[Event]) -> Result<(), Errno>;

    /// The device's name under `/sys/class/input`, `inputN`.
    ///
    /// # Errors
    ///
    /// What refused to say it.
    fn system_name(&self) -> Result<String, Errno>;
}

impl Emitter for Device {
    /// `events` sent, then the end of their frame (`SYN_REPORT`), in one
    /// write: a reader sees them together.
    ///
    /// # Errors
    ///
    /// What the kernel answered to the write: [`Errno::INVAL`] for an event
    /// the device has no capability for is not among them -- the kernel
    /// drops such an event silently.
    fn emit(&self, events: &[Event]) -> Result<(), Errno> {
        let bytes: Vec<u8> = events
            .iter()
            .copied()
            .chain([Event::REPORT])
            .flat_map(Event::bytes)
            .collect();
        (&self.uinput)
            .write_all(&bytes)
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
    }

    /// The device's name under `/sys/class/input`, `inputN`: its event
    /// node is the `eventN` directory beneath it.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOTTY`] for a file that is no
    /// uinput device, [`Errno::NOENT`] for a device not made yet.
    fn system_name(&self) -> Result<String, Errno> {
        let mut name = [0; raw::uinput::SYSTEM_NAME_ROOM];
        let written = raw::uinput::system_name(self.uinput.as_fd(), &mut name);
        named(&name, written)
    }
}

/// The name the kernel wrote into `name`, where it answered `written`
/// bytes: the text before its NUL, the count clamped to the buffer.
fn named(name: &[u8], written: Result<libc::c_int, Errno>) -> Result<String, Errno> {
    let written = usize::try_from(written?).unwrap_or(0);
    let said = name.get(..written).unwrap_or(name);
    let text = said.split(|byte| *byte == 0).next().unwrap_or_default();
    String::from_utf8(text.to_vec()).map_err(|_| Errno::INVAL)
}

impl Drop for Device {
    fn drop(&mut self) {
        // The kernel takes the device away when its last open is closed as
        // well; the request says so at once, and a refusal leaves only that.
        let _ = raw::uinput::device_request(self.uinput.as_fd(), raw::uinput::DEVICE_DESTROY);
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;

    use super::{
        ABSOLUTE_X, Axis, BUS_VIRTUAL, BUTTON_LEFT, BUTTON_TOUCH, Description, Device, EVENT_SIZE,
        Emitter, Event, KEY_1, KEY_2, KEY_3, KEY_4, KEY_B, KEY_COMMA, KEY_D, KEY_DOWN, KEY_E,
        KEY_ENTER, KEY_ESCAPE, KEY_F, KEY_F10, KEY_G, KEY_HOME, KEY_I, KEY_K, KEY_L, KEY_LEFT,
        KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_N, KEY_P, KEY_R, KEY_RIGHT,
        KEY_S, KEY_TAB, KEY_UP, KEY_W, Kind, PROPERTY_POINTER, RELATIVE_X, RELATIVE_Y, Request,
        SWITCH_LID, made, named, requests,
    };
    use crate::raw::uinput::{
        ABSOLUTE_SETUP, AbsoluteInformation, AbsoluteSetup, DEVICE_CREATE, DEVICE_DESTROY,
        DEVICE_SETUP, GET_SYSTEM_NAME, Id, NAME_SIZE, SET_ABSOLUTE_BIT, SET_EVENT_BIT, SET_KEY_BIT,
        SET_PROPERTY_BIT, SET_RELATIVE_BIT, SET_SWITCH_BIT, Setup, request,
    };

    fn pointer() -> Description {
        Description {
            name: "atomos test pointer".to_owned(),
            bus: BUS_VIRTUAL,
            vendor: 0x1234,
            product: 0x5678,
            keys: vec![BUTTON_LEFT],
            relative: vec![RELATIVE_X, RELATIVE_Y],
            absolute: Vec::new(),
            switches: Vec::new(),
            properties: vec![PROPERTY_POINTER],
        }
    }

    fn null() -> OwnedFd {
        OwnedFd::from(File::open("/dev/null").expect("/dev/null"))
    }

    #[test]
    fn every_request_is_numbered_as_the_kernel_s_header_numbers_it() {
        // The values of linux/uinput.h on x86_64, as the C preprocessor
        // computes them.
        assert_eq!(DEVICE_CREATE, 0x5501);
        assert_eq!(DEVICE_DESTROY, 0x5502);
        assert_eq!(DEVICE_SETUP, 0x405c_5503);
        assert_eq!(ABSOLUTE_SETUP, 0x401c_5504);
        assert_eq!(SET_EVENT_BIT, 0x4004_5564);
        assert_eq!(SET_KEY_BIT, 0x4004_5565);
        assert_eq!(SET_RELATIVE_BIT, 0x4004_5566);
        assert_eq!(SET_ABSOLUTE_BIT, 0x4004_5567);
        assert_eq!(SET_SWITCH_BIT, 0x4004_556d);
        assert_eq!(SET_PROPERTY_BIT, 0x4004_556e);
        assert_eq!(GET_SYSTEM_NAME, 0x8040_552c);
    }

    /// The key codes as `linux/input-event-codes.h` (Linux 6.12) numbers
    /// them, in its order.
    #[test]
    fn every_key_is_numbered_as_the_kernel_s_header_numbers_it() {
        assert_eq!(
            [
                KEY_ESCAPE,
                KEY_1,
                KEY_2,
                KEY_3,
                KEY_4,
                KEY_TAB,
                KEY_W,
                KEY_E,
                KEY_R,
                KEY_I,
                KEY_P,
                KEY_ENTER,
                KEY_LEFT_CTRL,
                KEY_S,
                KEY_D,
                KEY_F,
                KEY_G,
                KEY_K,
                KEY_L,
                KEY_LEFT_SHIFT,
                KEY_B,
                KEY_N,
                KEY_COMMA,
                KEY_LEFT_ALT,
                KEY_F10,
                KEY_HOME,
                KEY_UP,
                KEY_LEFT,
                KEY_RIGHT,
                KEY_DOWN,
                KEY_LEFT_META,
            ],
            [
                1, 2, 3, 4, 5, 15, 17, 18, 19, 23, 25, 28, 29, 31, 32, 33, 34, 37, 38, 42, 48, 49,
                51, 56, 68, 102, 103, 105, 106, 108, 125
            ]
        );
    }

    #[test]
    fn every_structure_is_laid_out_as_the_kernel_s_header_lays_it_out() {
        assert_eq!(size_of::<Id>(), 8);
        assert_eq!(size_of::<Setup>(), 92);
        assert_eq!(std::mem::offset_of!(Setup, name), 8);
        assert_eq!(std::mem::offset_of!(Setup, ff_effects_max), 8 + NAME_SIZE);
        assert_eq!(size_of::<AbsoluteInformation>(), 24);
        assert_eq!(size_of::<AbsoluteSetup>(), 28);
        assert_eq!(std::mem::offset_of!(AbsoluteSetup, absinfo), 4);
        assert_eq!(std::mem::offset_of!(AbsoluteInformation, resolution), 20);
    }

    #[test]
    fn a_device_is_made_by_its_capabilities_then_its_axes_then_its_name() {
        let mut touchpad = pointer();
        touchpad.relative.clear();
        touchpad.keys.push(BUTTON_TOUCH);
        touchpad.absolute.push(Axis {
            code: ABSOLUTE_X,
            minimum: 0,
            maximum: 1200,
            resolution: 12,
        });
        touchpad.switches.push(SWITCH_LID);
        let made = requests(&touchpad).expect("requests");
        let mut name = [0; NAME_SIZE];
        name[..19].copy_from_slice(b"atomos test pointer");
        assert_eq!(
            made,
            [
                Request::Bit(SET_EVENT_BIT, Kind::Key.number()),
                Request::Bit(SET_KEY_BIT, BUTTON_LEFT),
                Request::Bit(SET_KEY_BIT, BUTTON_TOUCH),
                Request::Bit(SET_EVENT_BIT, Kind::Absolute.number()),
                Request::Bit(SET_ABSOLUTE_BIT, ABSOLUTE_X),
                Request::Bit(SET_EVENT_BIT, Kind::Switch.number()),
                Request::Bit(SET_SWITCH_BIT, SWITCH_LID),
                Request::Bit(SET_PROPERTY_BIT, PROPERTY_POINTER),
                Request::Absolute(AbsoluteSetup {
                    code: ABSOLUTE_X,
                    absinfo: AbsoluteInformation {
                        value: 0,
                        minimum: 0,
                        maximum: 1200,
                        fuzz: 0,
                        flat: 0,
                        resolution: 12,
                    },
                }),
                Request::Setup(Setup {
                    id: Id {
                        bustype: BUS_VIRTUAL,
                        vendor: 0x1234,
                        product: 0x5678,
                        version: 1,
                    },
                    name,
                    ff_effects_max: 0,
                }),
                Request::Create,
            ]
        );
        let relative = requests(&pointer()).expect("requests");
        assert_eq!(
            relative[2],
            Request::Bit(SET_EVENT_BIT, Kind::Relative.number())
        );
    }

    #[test]
    fn a_name_the_kernel_cannot_hold_is_refused_before_a_request() {
        let mut long = pointer();
        long.name = "n".repeat(NAME_SIZE);
        assert_eq!(requests(&long), Err(Errno::INVAL));
        long.name = "n".repeat(NAME_SIZE - 1);
        assert!(requests(&long).is_ok());
        let mut nul = pointer();
        nul.name = "a\0b".to_owned();
        assert_eq!(requests(&nul), Err(Errno::INVAL));
    }

    #[test]
    fn every_request_reaches_the_file_it_is_made_on() {
        // /dev/null is no uinput device: the kernel refuses each request as
        // one it does not know, which shows it was made.
        let null = null();
        let device = std::os::fd::AsFd::as_fd(&null);
        for request in requests(&pointer())
            .expect("requests")
            .iter()
            .chain([&Request::Absolute(AbsoluteSetup::default())])
        {
            assert_eq!(made(device, request), Err(Errno::NOTTY), "{request:?}");
        }
        assert_eq!(Device::create(null, &pointer()).err(), Some(Errno::NOTTY));
    }

    #[test]
    fn a_device_s_events_are_written_whole_with_the_end_of_their_frame() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("events");
        let written = OwnedFd::from(File::create(&path).expect("created"));
        let mut asked = Vec::new();
        let device = Device::created(written, &pointer(), |_, request| {
            asked.push(request.clone());
            Ok(())
        })
        .expect("made");
        assert_eq!(asked.last(), Some(&Request::Create));
        let motion = Event {
            kind: Kind::Relative,
            code: RELATIVE_X,
            value: -3,
        };
        device.emit(&[motion]).expect("sent");
        // The written file is no uinput device: its name is refused.
        assert_eq!(device.system_name(), Err(Errno::NOTTY));
        drop(device);
        let mut bytes = Vec::new();
        File::open(&path)
            .expect("opened")
            .read_to_end(&mut bytes)
            .expect("read");
        assert_eq!(bytes.len(), 2 * EVENT_SIZE);
        assert_eq!(&bytes[..16], &[0; 16]);
        assert_eq!(&bytes[16..18], &2_u16.to_ne_bytes());
        assert_eq!(&bytes[18..20], &0_u16.to_ne_bytes());
        assert_eq!(&bytes[20..24], &(-3_i32).to_ne_bytes());
        assert_eq!(&bytes[EVENT_SIZE..], &Event::REPORT.bytes());
    }

    #[test]
    fn a_refused_request_ends_the_making_and_a_refused_write_is_said() {
        let refused = Device::created(null(), &pointer(), |_, request| {
            if *request == Request::Create {
                Err(Errno::INVAL)
            } else {
                Ok(())
            }
        });
        assert_eq!(refused.err(), Some(Errno::INVAL));
        // Opened for reading alone, a file cannot be written.
        let device = Device::created(null(), &pointer(), |_, _| Ok(())).expect("made");
        assert_eq!(device.emit(&[]), Err(Errno::BADF));
    }

    #[test]
    fn a_system_name_is_the_text_before_its_nul() {
        assert_eq!(named(b"input42\0\0\0", Ok(8)), Ok("input42".to_owned()));
        assert_eq!(named(b"input7", Ok(6)), Ok("input7".to_owned()));
        // A count past the buffer is clamped to it; a negative one reads
        // nothing; a refusal is handed on.
        assert_eq!(named(b"input7", Ok(99)), Ok("input7".to_owned()));
        assert_eq!(named(b"input7", Ok(-1)), Ok(String::new()));
        assert_eq!(named(b"\xff\0", Ok(2)), Err(Errno::INVAL));
        assert_eq!(named(b"input7", Err(Errno::NOTTY)), Err(Errno::NOTTY));
    }

    #[test]
    fn a_request_s_number_is_its_direction_size_type_and_number() {
        assert_eq!(request(0, 1, 0), 0x5501);
        assert_eq!(request(2, 44, 64), 0x8040_552c);
    }

    #[test]
    #[should_panic(expected = "an argument too large for a request's size")]
    fn an_argument_too_large_for_a_request_s_size_bits_is_refused() {
        let _ = request(1, 3, 1 << 14);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_capability_is_asked_once_and_the_device_made_last(
            keys in proptest::collection::btree_set(0_u16..0x2ff, 0..8),
            relative in proptest::collection::btree_set(0_u16..0x10, 0..4),
            switches in proptest::collection::btree_set(0_u16..0x10, 0..4),
        ) {
            let mut description = pointer();
            description.keys = keys.iter().copied().collect();
            description.relative = relative.iter().copied().collect();
            description.switches = switches.iter().copied().collect();
            let made = requests(&description).expect("requests");
            proptest::prop_assert_eq!(made.last(), Some(&Request::Create));
            let bits = made.iter().filter(|request| matches!(request, Request::Bit(kind, _) if *kind != SET_EVENT_BIT && *kind != SET_PROPERTY_BIT)).count();
            proptest::prop_assert_eq!(bits, keys.len() + relative.len() + switches.len());
            let kinds = made.iter().filter(|request| matches!(request, Request::Bit(kind, _) if *kind == SET_EVENT_BIT)).count();
            let expected = [!keys.is_empty(), !relative.is_empty(), !switches.is_empty()].iter().filter(|set| **set).count();
            proptest::prop_assert_eq!(kinds, expected);
        }
    }

    #[test]
    fn every_kind_is_numbered_as_input_h_numbers_it() {
        assert_eq!(
            [
                Kind::Synchronisation,
                Kind::Key,
                Kind::Relative,
                Kind::Absolute,
                Kind::Switch
            ]
            .map(Kind::number),
            [0, 1, 2, 3, 5]
        );
    }
}
