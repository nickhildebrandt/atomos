// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland-tablet-tool.c`; read in behaviour and written anew,
//! no code of Mutter's.
//!
//! Drawing tablets as the desktop takes them (roadmap M22.155): a tablet
//! and its pad described as they are plugged ([`Plugged`]), each tool as
//! it is first seen over a tablet ([`ToolSeen`]), and each of a tool's
//! frames ([`ToolFrame`]) -- the values libinput reads, made into what
//! tablet-v2 tells, as Mutter's `meta-wayland-tablet-tool.c` makes them.
//!
//! What libinput says of a device is read off it by [`super::libinput`];
//! what that is told as is decided by the pure functions here, tested
//! here.

use atomos_wayland::tablet::{GroupInfo, TabletInfo};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::{
    Capability as ToolCapability, Type as ToolType,
};
use atomos_wayland_protocols::tablet::server::zwp_tablet_v2::Bustype;
use input::event::tablet_tool::TabletToolType;

/// The kernel's `BTN_LEFT`: what a tool's tip presses where the client
/// under it takes no tablet.
pub const BTN_LEFT: u32 = 0x110;

/// The kernel's `BTN_RIGHT`.
pub const BTN_RIGHT: u32 = 0x111;

/// The kernel's `BTN_MIDDLE`.
pub const BTN_MIDDLE: u32 = 0x112;

/// The kernel's `BTN_STYLUS`: a stylus's lower button.
pub const BTN_STYLUS: u32 = 0x14b;

/// The kernel's `BTN_STYLUS2`: a stylus's upper button.
pub const BTN_STYLUS2: u32 = 0x14c;

/// A device plugged that tablet-v2 tells of: described once, as it is
/// found, by the reader, which numbers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plugged {
    /// A tablet, whose tools draw.
    Tablet {
        /// The reader's number of it.
        device: u32,
        /// What clients are told of it.
        info: TabletInfo,
    },
    /// A tablet's pad: its buttons, rings, strips and dials.
    Pad {
        /// The reader's number of it.
        device: u32,
        /// The reader's number of the tablet it is of: the tablet of its
        /// group, which the reader found first.
        tablet: u32,
        /// Its device node's path.
        path: WireString,
        /// How many buttons it has.
        buttons: u32,
        /// Its groups, each control in one.
        groups: Vec<GroupInfo>,
    },
}

/// The axes a tool has beyond its position, as libinput says it has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each an axis libinput says a tool has or not"
)]
pub struct ToolAxes {
    /// Pressure on its tip.
    pub pressure: bool,
    /// Distance above the tablet.
    pub distance: bool,
    /// Tilt.
    pub tilt: bool,
    /// Turn about its own axis.
    pub rotation: bool,
    /// An airbrush's finger wheel.
    pub slider: bool,
    /// A lens's wheel.
    pub wheel: bool,
}

impl ToolAxes {
    /// The capabilities tablet-v2 tells of them.
    #[must_use]
    pub fn capabilities(self) -> Vec<ToolCapability> {
        [
            (self.tilt, ToolCapability::Tilt),
            (self.pressure, ToolCapability::Pressure),
            (self.distance, ToolCapability::Distance),
            (self.rotation, ToolCapability::Rotation),
            (self.slider, ToolCapability::Slider),
            (self.wheel, ToolCapability::Wheel),
        ]
        .into_iter()
        .filter_map(|(has, capability)| has.then_some(capability))
        .collect()
    }
}

/// A tool first seen over a tablet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSeen {
    /// The reader's number of the tablet.
    pub tablet: u32,
    /// Its kind.
    pub kind: ToolType,
    /// Its serial number, nought where it has none.
    pub serial: u64,
    /// Wacom's number of its kind, nought where it has none.
    pub wacom_id: u64,
    /// Its axes.
    pub axes: ToolAxes,
}

/// One frame of a tool: where it is, in the logical space once the loop
/// counted it (a share of the space, from 0 to 1, as the reader reads it),
/// each axis it has as tablet-v2 tells it, and whether it came or went, or
/// its tip went down or up.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ToolFrame {
    /// Where, across.
    pub x: f64,
    /// Where, down.
    pub y: f64,
    /// Pressure on its tip, from 0 to 65535.
    pub pressure: u16,
    /// Distance above the tablet, from 0 to 65535.
    pub distance: u16,
    /// Tilt in degrees: to the right, and towards the person.
    pub tilt: (f32, f32),
    /// Turn about its own axis, in degrees clockwise.
    pub rotation: f32,
    /// An airbrush's finger wheel, from -65535 to 65535.
    pub slider: i32,
    /// A lens's wheel turned by this many degrees.
    pub wheel: f32,
    /// A lens's wheel turned by this many clicks.
    pub clicks: i16,
    /// Whether the tool came near the tablet (true) or left it (false), in
    /// this frame.
    pub proximity: Option<bool>,
    /// Whether its tip went down (true) or up (false), in this frame.
    pub tip: Option<bool>,
}

/// What tablet-v2 tells of a normalised axis -- libinput's pressure or
/// distance, from 0 to 1 --: from 0 to 65535.
#[must_use]
pub fn normalised(value: f64) -> u16 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to the range of the type first"
    )]
    let told = (value.clamp(0.0, 1.0) * 65535.0).round() as u16;
    told
}

/// What tablet-v2 tells of an airbrush's slider -- libinput's, from -1 to
/// 1 --: from -65535 to 65535.
#[must_use]
pub fn slider(value: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to a range the type holds first"
    )]
    let told = (value.clamp(-1.0, 1.0) * 65535.0).round() as i32;
    told
}

/// A wheel's clicks as tablet-v2 tells them: libinput's whole clicks,
/// held to what the frame holds.
#[must_use]
pub fn clicks(value: f64) -> i16 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to the range of the type first"
    )]
    let told = value
        .round()
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
    told
}

/// The bus tablet-v2 names for the kernel's `bustype`, where it names it.
#[must_use]
pub fn bus(bustype: u32) -> Option<Bustype> {
    Bustype::try_from(bustype).ok()
}

/// The device node of the kernel's `sysname`, `event7`.
#[must_use]
pub fn node_path(sysname: &str) -> WireString {
    WireString::try_from(format!("/dev/input/{sysname}")).unwrap_or_default()
}

/// A device's name as a client is told it: none where it holds a NUL, which
/// the wire cannot carry.
#[must_use]
pub fn name(name: String) -> WireString {
    WireString::try_from(name).unwrap_or_default()
}

/// The place of the control numbered `number` among the pad's controls of
/// its kind, counted over its groups in order, each group's own in their
/// numbers' order, as the pad's objects are handed out: `groups` holds,
/// for each group, the numbers of the controls of the kind in it. None
/// where no group holds it.
#[must_use]
pub fn control_index(groups: &[Vec<u32>], number: u32) -> Option<usize> {
    groups.iter().flatten().position(|held| *held == number)
}

/// How many controls a pad has of a kind libinput counts by asking for
/// each number, the first number none holds: `held` says whether one of
/// the pad's groups holds the control of a number. libinput numbers a
/// pad's controls of a kind from 0, each in one group. At most 256.
#[must_use]
pub fn counted(held: impl Fn(u32) -> bool) -> u32 {
    (0..=u8::MAX.into())
        .find(|number| !held(*number))
        .unwrap_or(256)
}

/// What tablet-v2 calls libinput's kind of a tool, where it serves it: a
/// totem it does not.
#[must_use]
pub const fn tool_kind(kind: TabletToolType) -> Option<ToolType> {
    Some(match kind {
        TabletToolType::Pen => ToolType::Pen,
        TabletToolType::Eraser => ToolType::Eraser,
        TabletToolType::Brush => ToolType::Brush,
        TabletToolType::Pencil => ToolType::Pencil,
        TabletToolType::Airbrush => ToolType::Airbrush,
        TabletToolType::Mouse => ToolType::Mouse,
        TabletToolType::Lens => ToolType::Lens,
        _ => return None,
    })
}

/// An angle of a tool's as its frame holds it: degrees need no more than
/// a single's precision, the wire's fixed point less.
#[must_use]
pub fn degrees(value: f64) -> f32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a tool's degrees, well within a single's range"
    )]
    let held = value as f32;
    held
}

/// A ring's angle, in degrees, as tablet-v2 tells it: none where the
/// finger lifted, which libinput says by -1.
#[must_use]
pub fn ring_angle(position: f64) -> Option<f64> {
    (position >= 0.0).then_some(position)
}

/// A strip's position as tablet-v2 tells it, from 0 to 65535: none where
/// the finger lifted, which libinput says by -1.
#[must_use]
pub fn strip_position(position: f64) -> Option<u32> {
    (position >= 0.0).then(|| u32::from(normalised(position)))
}

/// A dial's turn in 120ths of a detent, whole, as tablet-v2 tells it.
#[must_use]
pub fn dial_value(value120: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to the range of the type first"
    )]
    let told = value120
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    told
}

/// The pointer's button a tool's button presses where the client under it
/// takes no tablet: the lower button the middle one, the upper the right,
/// as the X server's tablet drivers map them -- atomos's own choice
/// (decision 0116), not read from Mutter --; any other is its own.
#[must_use]
pub const fn pointer_button(button: u32) -> u32 {
    match button {
        BTN_STYLUS => BTN_MIDDLE,
        BTN_STYLUS2 => BTN_RIGHT,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use input::event::tablet_tool::TabletToolType;

    use super::{
        BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_STYLUS, BTN_STYLUS2, Bustype, ToolAxes,
        ToolCapability, ToolType, bus, clicks, control_index, counted, degrees, dial_value, name,
        node_path, normalised, pointer_button, ring_angle, slider, strip_position, tool_kind,
    };

    /// Verifies: M22.155. Technique: equivalence partitioning (a control
    /// moved, one lifted), and boundary values. Oracle: libinput's
    /// `libinput_event_tablet_pad_get_ring_position` and `_strip_position`
    /// (-1 where the finger lifted), tablet-v2's `angle`, `position`
    /// ("0 to 65535") and `delta` (120ths).
    #[test]
    fn a_pad_s_controls_are_told_on_tablet_v2_s_scale_and_lifted_as_none() {
        assert_eq!(ring_angle(-1.0), None);
        assert_eq!(ring_angle(0.0), Some(0.0));
        assert_eq!(ring_angle(359.5), Some(359.5));
        assert_eq!(strip_position(-1.0), None);
        assert_eq!(strip_position(1.0), Some(65535));
        assert_eq!(dial_value(-120.4), -120);
        assert_eq!(dial_value(f64::MAX), i32::MAX);
        assert!((f64::from(degrees(-45.25)) + 45.25).abs() < f64::EPSILON);
    }

    /// Verifies: M22.155. Technique: boundary values (none, some, the
    /// bound). Oracle: libinput's numbering of a pad's controls from 0.
    #[test]
    fn a_pad_s_controls_are_counted_to_the_first_number_none_holds() {
        assert_eq!(counted(|_| false), 0);
        assert_eq!(counted(|number| number < 2), 2);
        assert_eq!(counted(|_| true), 256);
    }

    /// Verifies: M22.155. Technique: equivalence partitioning by kind.
    /// Oracle: tablet-v2's `type` enumeration, which has no totem.
    #[test]
    fn each_kind_of_tool_but_a_totem_is_served() {
        for (libinput, served) in [
            (TabletToolType::Pen, ToolType::Pen),
            (TabletToolType::Eraser, ToolType::Eraser),
            (TabletToolType::Brush, ToolType::Brush),
            (TabletToolType::Pencil, ToolType::Pencil),
            (TabletToolType::Airbrush, ToolType::Airbrush),
            (TabletToolType::Mouse, ToolType::Mouse),
            (TabletToolType::Lens, ToolType::Lens),
        ] {
            assert_eq!(tool_kind(libinput), Some(served));
        }
        assert_eq!(tool_kind(TabletToolType::Totem), None);
    }

    /// Verifies: M22.155. Technique: boundary values (each end of each
    /// range, past it, the middle). Oracle: tablet-v2's `pressure`,
    /// `distance` ("0 to 65535") and `slider` ("-65535 to 65535"), and
    /// libinput's normalised axes.
    #[test]
    fn each_axis_is_told_on_tablet_v2_s_scale() {
        assert_eq!(normalised(0.0), 0);
        assert_eq!(normalised(0.5), 32768);
        assert_eq!(normalised(1.0), 65535);
        assert_eq!(normalised(1.5), 65535);
        assert_eq!(normalised(-0.1), 0);
        assert_eq!(slider(-1.0), -65535);
        assert_eq!(slider(0.0), 0);
        assert_eq!(slider(2.0), 65535);
        assert_eq!(clicks(-1.0), -1);
        assert_eq!(clicks(1e9), i16::MAX);
    }

    /// Verifies: M22.155. Technique: equivalence partitioning (a bus named,
    /// one not; a name the wire carries, one it does not). Oracle:
    /// tablet-v2's `bustype` enumeration and the kernel's `BUS_*`.
    #[test]
    fn a_device_is_described_by_its_bus_node_and_name() {
        assert_eq!(bus(0x03), Some(Bustype::Usb));
        assert_eq!(bus(0x18), Some(Bustype::I2c));
        // BUS_HOST: no bus of tablet-v2's.
        assert_eq!(bus(0x19), None);
        assert_eq!(node_path("event7"), "/dev/input/event7");
        assert_eq!(name("Wacom Intuos".to_owned()), "Wacom Intuos");
        assert_eq!(name("a\0b".to_owned()), "");
    }

    /// Verifies: M22.155. Technique: equivalence partitioning (a control in
    /// the first group, one in a later group, numbered out of order, one in
    /// none). Oracle: Mutter's `meta-wayland-tablet-pad-group.c`, which
    /// hands each group the controls `libinput_tablet_pad_mode_group_has_*`
    /// names.
    #[test]
    fn a_control_is_found_by_its_place_among_the_groups() {
        let groups = [vec![1], vec![0, 2]];
        assert_eq!(control_index(&groups, 1), Some(0));
        assert_eq!(control_index(&groups, 0), Some(1));
        assert_eq!(control_index(&groups, 2), Some(2));
        assert_eq!(control_index(&groups, 3), None);
    }

    /// Verifies: M22.155. Technique: equivalence partitioning by axis.
    /// Oracle: tablet-v2's `capability` enumeration.
    #[test]
    fn a_tool_s_axes_are_its_capabilities() {
        assert_eq!(ToolAxes::default().capabilities(), []);
        let every = ToolAxes {
            pressure: true,
            distance: true,
            tilt: true,
            rotation: true,
            slider: true,
            wheel: true,
        };
        assert_eq!(
            every.capabilities(),
            [
                ToolCapability::Tilt,
                ToolCapability::Pressure,
                ToolCapability::Distance,
                ToolCapability::Rotation,
                ToolCapability::Slider,
                ToolCapability::Wheel,
            ]
        );
    }

    /// Verifies: M22.155. Technique: equivalence partitioning by button.
    /// Oracle: decision 0116 (the middle button for `BTN_STYLUS`, the
    /// right for `BTN_STYLUS2`, as the X server's tablet drivers map them).
    #[test]
    fn a_tool_s_buttons_press_the_pointer_s_where_no_tablet_is_taken() {
        assert_eq!(pointer_button(BTN_STYLUS), BTN_MIDDLE);
        assert_eq!(pointer_button(BTN_STYLUS2), BTN_RIGHT);
        assert_eq!(pointer_button(BTN_LEFT), BTN_LEFT);
    }
}
