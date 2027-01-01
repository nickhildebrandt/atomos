// SPDX-License-Identifier: Apache-2.0

//! tablet-v2 over a socket pair (roadmap M22.155): each tablet seat handed
//! every tablet, tool and pad, described, at either version, and those
//! plugged or unplugged later; a tool's proximity, axes, tip and buttons
//! told to the client of its focus alone, each batch ended by a frame; a
//! tool's cursor for the latest entry alone, and the `role` error; a pad's
//! focus, buttons, rings, strips, dials and modes; objects destroyed
//! forgotten, and the bound on tablet seats.

mod common;

use atomos_wayland::quota;
use atomos_wayland::seat::{CursorImage, SEAT_VERSION};
use atomos_wayland::tablet::{
    Axes, Control, GroupInfo, PadId, PadInfo, TABLET_VERSION, TabletId, TabletInfo, ToolId,
    ToolInfo,
};
use atomos_wayland_protocols::tablet::client::zwp_tablet_manager_v2::ZwpTabletManagerV2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_group_v2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_strip_v2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_pad_v2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_seat_v2::{self, ZwpTabletSeatV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_tool_v2::{self, ZwpTabletToolV2};
use atomos_wayland_protocols::tablet::client::zwp_tablet_v2;
use atomos_wayland_protocols::tablet::client::{zwp_tablet_pad_dial_v2, zwp_tablet_pad_ring_v2};
use atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::{
    Capability as ToolCapability, Type as ToolType,
};
use atomos_wayland_protocols::tablet::server::zwp_tablet_v2::Bustype;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Proxy, WEnum};

use common::client::{Event, TabletEvent};
use common::{World, wire};

/// `wl_display.no_memory`: a bound of the compositor's met.
const NO_MEMORY: u32 = 2;

/// `zwp_tablet_tool_v2.role`.
const ROLE: u32 = 0;

/// The value of a wire enumeration, or the unknown number.
fn value<T: std::fmt::Debug>(told: &WEnum<T>) -> String {
    match told {
        WEnum::Value(value) => format!("{value:?}"),
        WEnum::Unknown(number) => format!("unknown {number}"),
    }
}

/// One of tablet-v2's events, as a line naming what it says.
fn line(event: &TabletEvent) -> String {
    match event {
        TabletEvent::Seat(event) => seat_line(event),
        TabletEvent::Tablet(event) => tablet_line(event),
        TabletEvent::Tool(event) => tool_line(event),
        TabletEvent::Pad(event) => pad_line(event),
        TabletEvent::Group(event) => group_line(event),
        TabletEvent::Ring(event) => match event {
            zwp_tablet_pad_ring_v2::Event::Source { source } => {
                format!("ring source {}", value(source))
            }
            zwp_tablet_pad_ring_v2::Event::Angle { degrees } => format!("ring angle {degrees}"),
            zwp_tablet_pad_ring_v2::Event::Stop => "ring stop".to_owned(),
            zwp_tablet_pad_ring_v2::Event::Frame { time } => format!("ring frame {time}"),
        },
        TabletEvent::Strip(event) => match event {
            zwp_tablet_pad_strip_v2::Event::Source { source } => {
                format!("strip source {}", value(source))
            }
            zwp_tablet_pad_strip_v2::Event::Position { position } => {
                format!("strip position {position}")
            }
            zwp_tablet_pad_strip_v2::Event::Stop => "strip stop".to_owned(),
            zwp_tablet_pad_strip_v2::Event::Frame { time } => format!("strip frame {time}"),
        },
        TabletEvent::Dial(event) => match event {
            zwp_tablet_pad_dial_v2::Event::Delta { value120 } => format!("dial delta {value120}"),
            zwp_tablet_pad_dial_v2::Event::Frame { time } => format!("dial frame {time}"),
        },
    }
}

/// A tablet seat's event, as a line.
fn seat_line(event: &zwp_tablet_seat_v2::Event) -> String {
    match event {
        zwp_tablet_seat_v2::Event::TabletAdded { .. } => "tablet added".to_owned(),
        zwp_tablet_seat_v2::Event::ToolAdded { .. } => "tool added".to_owned(),
        zwp_tablet_seat_v2::Event::PadAdded { .. } => "pad added".to_owned(),
    }
}

/// A tablet's event, as a line.
fn tablet_line(event: &zwp_tablet_v2::Event) -> String {
    match event {
        zwp_tablet_v2::Event::Name { name } => format!("tablet name {name:?}"),
        zwp_tablet_v2::Event::Id { vid, pid } => format!("tablet id {vid:04x}:{pid:04x}"),
        zwp_tablet_v2::Event::Path { path } => format!("tablet path {path:?}"),
        zwp_tablet_v2::Event::Done => "tablet done".to_owned(),
        zwp_tablet_v2::Event::Removed => "tablet removed".to_owned(),
        zwp_tablet_v2::Event::Bustype { bustype } => format!("tablet bus {}", value(bustype)),
    }
}

/// A tool's event, as a line; serials left out.
fn tool_line(event: &zwp_tablet_tool_v2::Event) -> String {
    match event {
        zwp_tablet_tool_v2::Event::Type { tool_type } => format!("tool type {}", value(tool_type)),
        zwp_tablet_tool_v2::Event::HardwareSerial {
            hardware_serial_hi,
            hardware_serial_lo,
        } => format!("tool serial {hardware_serial_hi:x} {hardware_serial_lo:x}"),
        zwp_tablet_tool_v2::Event::HardwareIdWacom {
            hardware_id_hi,
            hardware_id_lo,
        } => format!("tool wacom {hardware_id_hi:x} {hardware_id_lo:x}"),
        zwp_tablet_tool_v2::Event::Capability { capability } => {
            format!("tool capability {}", value(capability))
        }
        zwp_tablet_tool_v2::Event::Done => "tool done".to_owned(),
        zwp_tablet_tool_v2::Event::Removed => "tool removed".to_owned(),
        zwp_tablet_tool_v2::Event::ProximityIn { .. } => "tool in".to_owned(),
        zwp_tablet_tool_v2::Event::ProximityOut => "tool out".to_owned(),
        zwp_tablet_tool_v2::Event::Down { .. } => "tool down".to_owned(),
        zwp_tablet_tool_v2::Event::Up => "tool up".to_owned(),
        zwp_tablet_tool_v2::Event::Motion { x, y } => format!("tool motion {x} {y}"),
        zwp_tablet_tool_v2::Event::Pressure { pressure } => format!("tool pressure {pressure}"),
        zwp_tablet_tool_v2::Event::Distance { distance } => format!("tool distance {distance}"),
        zwp_tablet_tool_v2::Event::Tilt { tilt_x, tilt_y } => {
            format!("tool tilt {tilt_x} {tilt_y}")
        }
        zwp_tablet_tool_v2::Event::Rotation { degrees } => format!("tool rotation {degrees}"),
        zwp_tablet_tool_v2::Event::Slider { position } => format!("tool slider {position}"),
        zwp_tablet_tool_v2::Event::Wheel { degrees, clicks } => {
            format!("tool wheel {degrees} {clicks}")
        }
        zwp_tablet_tool_v2::Event::Button { button, state, .. } => {
            format!("tool button {button} {}", value(state))
        }
        zwp_tablet_tool_v2::Event::Frame { time } => format!("tool frame {time}"),
    }
}

/// A pad's event, as a line; serials left out.
fn pad_line(event: &zwp_tablet_pad_v2::Event) -> String {
    match event {
        zwp_tablet_pad_v2::Event::Group { .. } => "pad group".to_owned(),
        zwp_tablet_pad_v2::Event::Path { path } => format!("pad path {path:?}"),
        zwp_tablet_pad_v2::Event::Buttons { buttons } => format!("pad buttons {buttons}"),
        zwp_tablet_pad_v2::Event::Done => "pad done".to_owned(),
        zwp_tablet_pad_v2::Event::Button {
            time,
            button,
            state,
        } => format!("pad button {time} {button} {}", value(state)),
        zwp_tablet_pad_v2::Event::Enter { .. } => "pad enter".to_owned(),
        zwp_tablet_pad_v2::Event::Leave { .. } => "pad leave".to_owned(),
        zwp_tablet_pad_v2::Event::Removed => "pad removed".to_owned(),
    }
}

/// A pad group's event, as a line; serials left out.
fn group_line(event: &zwp_tablet_pad_group_v2::Event) -> String {
    match event {
        zwp_tablet_pad_group_v2::Event::Buttons { buttons } => {
            let numbers: Vec<u32> = buttons
                .as_chunks::<4>()
                .0
                .iter()
                .map(|bytes| u32::from_ne_bytes(*bytes))
                .collect();
            format!("group buttons {numbers:?}")
        }
        zwp_tablet_pad_group_v2::Event::Ring { .. } => "group ring".to_owned(),
        zwp_tablet_pad_group_v2::Event::Strip { .. } => "group strip".to_owned(),
        zwp_tablet_pad_group_v2::Event::Modes { modes } => format!("group modes {modes}"),
        zwp_tablet_pad_group_v2::Event::Done => "group done".to_owned(),
        zwp_tablet_pad_group_v2::Event::ModeSwitch { time, mode, .. } => {
            format!("group mode {time} {mode}")
        }
        zwp_tablet_pad_group_v2::Event::Dial { .. } => "group dial".to_owned(),
    }
}

/// tablet-v2's events among `events`, as lines.
fn tablet_lines(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Tablet(_, event) => Some(line(event)),
            _ => None,
        })
        .collect()
}

/// The tools a tablet seat was handed among `events`.
fn tools(events: &[Event]) -> Vec<ZwpTabletToolV2> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Tablet(_, TabletEvent::Seat(zwp_tablet_seat_v2::Event::ToolAdded { id })) => {
                Some(id.clone())
            }
            _ => None,
        })
        .collect()
}

/// The serials of each entry of a tool among `events`.
fn entries(events: &[Event]) -> Vec<u32> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Tablet(
                _,
                TabletEvent::Tool(zwp_tablet_tool_v2::Event::ProximityIn { serial, .. }),
            ) => Some(*serial),
            _ => None,
        })
        .collect()
}

/// A tablet seat of the world's client, bound at `version`.
fn tablet_seat(world: &mut World, version: u32) -> ZwpTabletSeatV2 {
    let manager: ZwpTabletManagerV2 = world.bind(version);
    let seat: WlSeat = world.bind(SEAT_VERSION);
    manager.get_tablet_seat(&seat, &world.queue(), ())
}

/// The world's tablet: a pen tablet on USB.
fn tablet(world: &World) -> TabletId {
    world
        .server
        .tablets
        .add_tablet::<atomos_wayland_harness::Harness>(TabletInfo {
            name: wire("Wacom Intuos Pro M Pen"),
            vendor: 0x056a,
            product: 0x0357,
            path: wire("/dev/input/event7"),
            bus: Some(Bustype::Usb),
        })
}

/// The world's stylus: serial and Wacom number, with pressure and tilt.
fn stylus(world: &World) -> ToolId {
    world
        .server
        .tablets
        .add_tool::<atomos_wayland_harness::Harness>(ToolInfo {
            kind: ToolType::Pen,
            serial: 0x1_0000_0002,
            wacom_id: 0x0802,
            capabilities: vec![ToolCapability::Pressure, ToolCapability::Tilt],
        })
}

/// The world's pad of `tablet`: two groups, the first with a ring, a strip
/// and a dial and two modes, the second with buttons alone.
fn pad(world: &World, tablet: TabletId) -> PadId {
    world
        .server
        .tablets
        .add_pad::<atomos_wayland_harness::Harness>(PadInfo {
            tablet,
            path: wire("/dev/input/event8"),
            buttons: 4,
            groups: vec![
                GroupInfo {
                    buttons: vec![0, 1],
                    rings: 1,
                    strips: 1,
                    dials: 1,
                    modes: 2,
                    mode: 0,
                },
                GroupInfo {
                    buttons: vec![2, 3],
                    ..GroupInfo::default()
                },
            ],
        })
}

/// A surface of the world's client, and the server's object of it.
fn surface(world: &mut World) -> ServerSurface {
    let surface = world.surface();
    world.on_server(&surface)
}

/// What a seat of version 2 is told of the world's tablet, stylus and pad.
fn described(version: u32) -> Vec<String> {
    let mut told = vec![
        "tablet added".to_owned(),
        "tablet name \"Wacom Intuos Pro M Pen\"".to_owned(),
        "tablet id 056a:0357".to_owned(),
        "tablet path \"/dev/input/event7\"".to_owned(),
    ];
    if version >= 2 {
        told.push("tablet bus Usb".to_owned());
    }
    told.extend(
        [
            "tablet done",
            "tool added",
            "tool type Pen",
            "tool serial 1 2",
            "tool wacom 0 802",
            "tool capability Pressure",
            "tool capability Tilt",
            "tool done",
            "pad added",
            "pad group",
            "group buttons [0, 1]",
            "group ring",
            "group strip",
        ]
        .map(str::to_owned),
    );
    if version >= 2 {
        told.push("group dial".to_owned());
    }
    told.extend(
        [
            "group modes 2",
            "group done",
            "pad group",
            "group buttons [2, 3]",
            "group modes 0",
            "group done",
            "pad path \"/dev/input/event8\"",
            "pad buttons 4",
            "pad done",
        ]
        .map(str::to_owned),
    );
    told
}

/// Verifies: M22.155. Technique: equivalence partitioning by version (1,
/// 2) and by when a device comes (before the seat, after it). Oracle:
/// tablet-v2 of wayland-protocols 1.50 (`tablet_added`, `tool_added`,
/// `pad_added` each followed by the device's description and `done`; a
/// tablet's `bustype` and a group's `dial` since version 2; `removed`).
#[test]
fn a_tablet_seat_is_handed_every_device_described_at_its_version_and_each_unplugged() {
    for version in [1, TABLET_VERSION] {
        let mut world = World::new();
        let plugged = tablet(&world);
        let _stylus = stylus(&world);
        let _pad = pad(&world, plugged);
        let _seat = tablet_seat(&mut world, version);
        assert_eq!(
            tablet_lines(&world.heard()),
            described(version),
            "{version}"
        );
        // Plugged with the seat there: handed at once -- a tool of no
        // serial nor Wacom number described without them.
        let second = tablet(&world);
        let eraser = world
            .server
            .tablets
            .add_tool::<atomos_wayland_harness::Harness>(ToolInfo {
                kind: ToolType::Eraser,
                serial: 0,
                wacom_id: 0,
                capabilities: Vec::new(),
            });
        let _second_pad = pad(&world, second);
        let told = tablet_lines(&world.heard());
        assert_eq!(told.first().map(String::as_str), Some("tablet added"));
        assert!(
            told.windows(3)
                .any(|three| three == ["tool added", "tool type Eraser", "tool done"]),
            "{told:?}"
        );
        assert_eq!(told.last().map(String::as_str), Some("pad done"));
        // A tablet unplugged takes its pads with it.
        world.server.tablets.remove_tool(eraser);
        world.server.tablets.remove_tablet(plugged);
        world.server.tablets.remove_tablet(second);
        assert_eq!(
            tablet_lines(&world.heard()),
            [
                "tool removed",
                "pad removed",
                "tablet removed",
                "pad removed",
                "tablet removed"
            ],
        );
        world.assert_served();
    }
}

/// Verifies: M22.155. Technique: state transition of one tool (out, in,
/// down with axes and a button, out with its tip down), and equivalence
/// partitioning by client (one with the tool's object, one without).
/// Oracle: `zwp_tablet_tool_v2` of tablet-v2 (`proximity_in` with the
/// tablet and surface; each axis; `down`; `button`; `frame` ending each
/// batch; `up` before `proximity_out`).
#[test]
fn a_tool_s_focus_is_told_its_axes_tip_and_buttons_each_frame_ended_and_left_with_its_tip_up() {
    let mut world = World::new();
    let plugged = tablet(&world);
    let stylus = stylus(&world);
    let _seat = tablet_seat(&mut world, TABLET_VERSION);
    let ours = surface(&mut world);
    let mut seated = world.seated_neighbour();
    let theirs = seated.surface_on_server.clone();
    let _ = world.heard();
    let tablets = &world.server.tablets;
    assert!(tablets.takes_tool(stylus, &ours));
    // The neighbour holds no tablet seat: the pointer is its.
    assert!(!tablets.takes_tool(stylus, &theirs));
    // Nothing focused: nothing told.
    assert_eq!(
        tablets.tool_frame(stylus, 1, &Axes::default(), Some(true), &[]),
        None
    );
    tablets.tool_focus(stylus, Some((plugged, &ours)), 2);
    // The same focus says nothing again.
    tablets.tool_focus(stylus, Some((plugged, &ours)), 2);
    let axes = Axes {
        position: Some((10.5, 20.0)),
        pressure: Some(30_000),
        distance: Some(0),
        tilt: Some((-5.0, 12.5)),
        rotation: Some(90.0),
        slider: Some(-100),
        wheel: Some((15.0, 1)),
    };
    let down = tablets
        .tool_frame(stylus, 3, &axes, Some(true), &[(0x14b, true)])
        .expect("the tip's down told");
    // Down already: a frame of a button alone answers the button's serial.
    let button = tablets
        .tool_frame(stylus, 4, &Axes::default(), Some(true), &[(0x14b, false)])
        .expect("the button told");
    assert!(u32::from(button) > u32::from(down));
    tablets.tool_focus(stylus, None, 5);
    let heard = world.heard();
    let entered = entries(&heard);
    assert!(
        entered.len() == 1 && entered[0] < u32::from(down),
        "{entered:?}"
    );
    assert_eq!(
        tablet_lines(&heard),
        [
            "tool in",
            "tool frame 2",
            "tool motion 10.5 20",
            "tool pressure 30000",
            "tool distance 0",
            "tool tilt -5 12.5",
            "tool rotation 90",
            "tool slider -100",
            "tool wheel 15 1",
            "tool down",
            "tool button 331 Pressed",
            "tool frame 3",
            "tool button 331 Released",
            "tool frame 4",
            "tool up",
            "tool out",
            "tool frame 5",
        ]
    );
    // The neighbour's surface focused: nothing told it, nor anyone.
    let tablets = &world.server.tablets;
    tablets.tool_focus(stylus, Some((plugged, &theirs)), 6);
    assert_eq!(tablets.tool_frame(stylus, 7, &axes, Some(true), &[]), None);
    assert_eq!(
        tablet_lines(&world.neighbour_heard(&mut seated.neighbour)),
        Vec::<String>::new()
    );
    // Back on ours, the tip lifted while away: a frame of axes alone.
    let tablets = &world.server.tablets;
    tablets.tool_focus(stylus, Some((plugged, &ours)), 8);
    assert_eq!(tablets.tool_frame(stylus, 9, &axes, Some(false), &[]), None);
    let told = tablet_lines(&world.heard());
    assert_eq!(told[..2], ["tool in", "tool frame 8"]);
    assert_eq!(told.last().map(String::as_str), Some("tool frame 9"));
    assert!(!told.iter().any(|line| line == "tool up"), "{told:?}");
    // Its tip put down and lifted again there.
    let tablets = &world.server.tablets;
    let _down = tablets
        .tool_frame(stylus, 10, &Axes::default(), Some(true), &[])
        .expect("the tip's down told");
    assert_eq!(
        tablets.tool_frame(stylus, 11, &Axes::default(), Some(false), &[]),
        None
    );
    assert_eq!(
        tablet_lines(&world.heard()),
        ["tool down", "tool frame 10", "tool up", "tool frame 11"]
    );
    // The tool gone with its tablet: out, then removed.
    world.server.tablets.remove_tool(stylus);
    assert_eq!(
        tablet_lines(&world.heard()),
        ["tool out", "tool frame 0", "tool removed"]
    );
    // Gone, it is focused nowhere and tells nothing.
    let tablets = &world.server.tablets;
    tablets.tool_focus(stylus, Some((plugged, &ours)), 10);
    assert_eq!(tablets.tool_frame(stylus, 11, &axes, Some(true), &[]), None);
    assert_eq!(tablet_lines(&world.heard()), Vec::<String>::new());
    world.assert_served();
    world.assert_neighbour_served(&mut seated.neighbour);
}

/// Verifies: M22.155. Technique: equivalence partitioning of a cursor's
/// serial (the latest entry's, an older one) and of its surface (none, a
/// cursor, one with another role). Oracle: `zwp_tablet_tool_v2.set_cursor`
/// of tablet-v2 ("the serial of the last `proximity_in`", the `role`
/// error).
#[test]
fn a_tool_s_cursor_is_taken_for_its_latest_entry_and_a_surface_of_another_role_is_refused() {
    let mut world = World::new();
    let plugged = tablet(&world);
    let stylus = stylus(&world);
    let _seat = tablet_seat(&mut world, TABLET_VERSION);
    let ours = surface(&mut world);
    let tool = tools(&world.heard()).pop().expect("the stylus handed");
    let tablets = &world.server.tablets;
    tablets.tool_focus(stylus, Some((plugged, &ours)), 1);
    tablets.tool_focus(stylus, None, 2);
    tablets.tool_focus(stylus, Some((plugged, &ours)), 3);
    let entered = entries(&world.heard());
    let [older, latest] = entered[..] else {
        panic!("two entries told: {entered:?}");
    };
    let cursor = world.surface();
    // An older entry's serial: not taken.
    tool.set_cursor(older, Some(&cursor), 1, 2);
    world.assert_served();
    assert_eq!(world.server.tool_cursors.len(), 0);
    tool.set_cursor(latest, Some(&cursor), 1, 2);
    tool.set_cursor(latest, None, 0, 0);
    world.assert_served();
    let cursor_on_server: ServerSurface = world.on_server(&cursor);
    assert!(
        matches!(
            &world.server.tool_cursors[..],
            [
                (first, CursorImage::Surface { surface, hotspot }),
                (second, CursorImage::Hidden),
            ] if *first == stylus && *second == stylus
                && *surface == cursor_on_server
                && (hotspot.x, hotspot.y) == (1, 2)
        ),
        "{:?}",
        world.server.tool_cursors
    );
    let window = world.window();
    tool.set_cursor(latest, Some(&window.surface), 0, 0);
    let message = world.assert_refused("zwp_tablet_tool_v2", ROLE);
    assert!(message.contains("role"), "{message}");
}

/// What a pad's controls do in the pad test, each told where the pad has
/// the control, and nothing told where it does not.
const CONTROLS: [Control; 8] = [
    Control::Ring {
        index: 0,
        angle: Some(45.5),
    },
    Control::Ring {
        index: 0,
        angle: None,
    },
    Control::Strip {
        index: 0,
        position: Some(1000),
    },
    Control::Strip {
        index: 0,
        position: None,
    },
    Control::Dial {
        index: 0,
        value120: -120,
    },
    // Controls the pad does not have: nothing told.
    Control::Ring {
        index: 1,
        angle: None,
    },
    Control::Strip {
        index: 1,
        position: None,
    },
    Control::Dial {
        index: 1,
        value120: 120,
    },
];

/// Verifies: M22.155. Technique: state transition of a pad's focus (none,
/// a surface, none), with each control moved while focused and while not.
/// Oracle: `zwp_tablet_pad_v2` of tablet-v2 (`enter` with the tablet,
/// `button`, `leave`), `zwp_tablet_pad_ring_v2`, `_strip_v2` and
/// `_dial_v2` (source, value or stop, frame) and `zwp_tablet_pad_group_v2`
/// (`mode_switch`, after each `enter` too).
#[test]
fn a_pad_s_focus_hears_its_buttons_rings_strips_dials_and_modes_alone() {
    let mut world = World::new();
    let plugged = tablet(&world);
    let pad = pad(&world, plugged);
    let _seat = tablet_seat(&mut world, TABLET_VERSION);
    let ours = surface(&mut world);
    let _ = world.heard();
    let tablets = &world.server.tablets;
    // Unfocused: nothing told, the mode kept.
    tablets.pad_button(pad, 1, 0, true);
    tablets.pad_mode(pad, 0, 1, 1);
    tablets.pad_focus(pad, Some(&ours));
    // The same focus says nothing again.
    tablets.pad_focus(pad, Some(&ours));
    tablets.pad_button(pad, 2, 3, true);
    tablets.pad_button(pad, 3, 3, false);
    for control in CONTROLS {
        tablets.pad_control(pad, 4, control);
    }
    tablets.pad_mode(pad, 0, 5, 0);
    // A group the pad does not have: nothing told.
    tablets.pad_mode(pad, 2, 5, 1);
    tablets.pad_focus(pad, None);
    tablets.pad_control(
        pad,
        6,
        Control::Strip {
            index: 0,
            position: Some(1),
        },
    );
    assert_eq!(
        tablet_lines(&world.heard()),
        [
            "pad enter",
            "group mode 0 1",
            "group mode 0 0",
            "pad button 2 3 Pressed",
            "pad button 3 3 Released",
            "ring source Finger",
            "ring angle 45.5",
            "ring frame 4",
            "ring source Finger",
            "ring stop",
            "ring frame 4",
            "strip source Finger",
            "strip position 1000",
            "strip frame 4",
            "strip source Finger",
            "strip stop",
            "strip frame 4",
            "dial delta -120",
            "dial frame 4",
            "group mode 5 0",
            "pad leave",
        ]
    );
    // Unplugged while focused: left first.
    let tablets = &world.server.tablets;
    tablets.pad_focus(pad, Some(&ours));
    tablets.remove_pad(pad);
    assert_eq!(
        tablet_lines(&world.heard()),
        [
            "pad enter",
            "group mode 0 0",
            "group mode 0 0",
            "pad leave",
            "pad removed"
        ]
    );
    // Gone, it is focused nowhere.
    world.server.tablets.pad_focus(pad, Some(&ours));
    assert_eq!(tablet_lines(&world.heard()), Vec::<String>::new());
    world.assert_served();
}

/// The lines among `events` that tell a focus: a pad's entry, its groups'
/// modes, a tool's coming in, its tip and its frames.
fn focus_lines(events: &[Event]) -> Vec<String> {
    tablet_lines(events)
        .into_iter()
        .filter(|line| {
            [
                "pad enter",
                "group mode ",
                "tool in",
                "tool down",
                "tool frame",
            ]
            .iter()
            .any(|kind| line.starts_with(kind))
        })
        .collect()
}

/// Verifies: M22.155. Technique: state transition of tablet seats made
/// while a tool, then a pad too, have the focus on their client's surface:
/// the client's first seat, made with the tool focused there and the pad
/// focused nowhere; its second, made with both focused there and the
/// tool's tip down. Oracle: tablet-v2 (a pad's `enter` with the tablet,
/// then each group's `mode_switch`; a tool's `proximity_in`, its `down`,
/// its `frame`), as `wl_keyboard`'s entry is told a keyboard made by the
/// focused client.
#[test]
fn a_tablet_seat_made_late_is_told_the_focus_its_client_has_already() {
    let mut world = World::new();
    let plugged = tablet(&world);
    let stylus = stylus(&world);
    let pad = pad(&world, plugged);
    let ours = surface(&mut world);
    let _ = world.heard();
    world
        .server
        .tablets
        .tool_focus(stylus, Some((plugged, &ours)), 1);
    let _first = tablet_seat(&mut world, TABLET_VERSION);
    assert_eq!(focus_lines(&world.heard()), ["tool in", "tool frame 0"]);
    // Entered, the tool's next frame reaches the seat.
    let tablets = &world.server.tablets;
    assert!(
        tablets
            .tool_frame(stylus, 2, &Axes::default(), Some(true), &[])
            .is_some()
    );
    tablets.pad_mode(pad, 0, 3, 1);
    tablets.pad_focus(pad, Some(&ours));
    let _ = world.heard();
    let _second = tablet_seat(&mut world, TABLET_VERSION);
    assert_eq!(
        focus_lines(&world.heard()),
        [
            "pad enter",
            "group mode 0 1",
            "group mode 0 0",
            "tool in",
            "tool down",
            "tool frame 0",
        ]
    );
    world.assert_served();
}

/// Verifies: M22.155. Technique: state transition (the client destroys
/// what it was handed). Oracle: tablet-v2's destructors; a client with no
/// object of a tool is not one that takes it.
#[test]
fn objects_a_client_destroyed_are_forgotten_and_told_nothing() {
    let mut world = World::new();
    let plugged = tablet(&world);
    let stylus = stylus(&world);
    let pad = pad(&world, plugged);
    let manager: ZwpTabletManagerV2 = world.bind(TABLET_VERSION);
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let seat = manager.get_tablet_seat(&seat, &world.queue(), ());
    // The manager destroyed: the seat it made lives on.
    manager.destroy();
    let ours = surface(&mut world);
    let heard = world.heard();
    let tool = tools(&heard).pop().expect("the stylus handed");
    tool.destroy();
    world.assert_served();
    assert!(!world.server.tablets.takes_tool(stylus, &ours));
    let tablets = &world.server.tablets;
    tablets.tool_focus(stylus, Some((plugged, &ours)), 1);
    assert_eq!(
        tablets.tool_frame(stylus, 2, &Axes::default(), None, &[]),
        None
    );
    // The seat destroyed: no pad entered, no device handed.
    seat.destroy();
    world.assert_served();
    let tablets = &world.server.tablets;
    tablets.pad_focus(pad, Some(&ours));
    let _later = tablet(&world);
    assert_eq!(tablet_lines(&world.heard()), Vec::<String>::new());
    world.assert_served();
}

/// Verifies: M22.155. Technique: boundary value analysis at
/// [`quota::TABLET_SEATS`] and one past it. Oracle: `crate::quota`
/// (`wl_display.no_memory`, the client ended).
#[test]
fn a_client_making_more_tablet_seats_than_it_may_is_ended() {
    let mut world = World::new();
    let manager: ZwpTabletManagerV2 = world.bind(TABLET_VERSION);
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let queue = world.queue();
    let seats: Vec<ZwpTabletSeatV2> = (0..quota::TABLET_SEATS)
        .map(|_| manager.get_tablet_seat(&seat, &queue, ()))
        .collect();
    world.assert_served();
    assert!(seats.iter().all(Proxy::is_alive));
    let _past = manager.get_tablet_seat(&seat, &queue, ());
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert!(message.contains("tablet seats"), "{message}");
}

/// Verifies: R22.33. Technique: state transition (at the bound, one seat
/// destroyed and one made again). Oracle: specification
/// (`quota::TABLET_SEATS`, each tablet seat counted while it lives).
#[test]
fn a_destroyed_tablet_seat_gives_its_place_under_the_bound_back() {
    let mut world = World::new();
    let manager: ZwpTabletManagerV2 = world.bind(TABLET_VERSION);
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let queue = world.queue();
    let seats: Vec<ZwpTabletSeatV2> = (0..quota::TABLET_SEATS)
        .map(|_| manager.get_tablet_seat(&seat, &queue, ()))
        .collect();
    world.assert_served();
    seats[0].destroy();
    let _again = manager.get_tablet_seat(&seat, &queue, ());
    world.assert_served();
}
