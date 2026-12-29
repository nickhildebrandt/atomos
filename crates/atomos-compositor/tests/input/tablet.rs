// SPDX-License-Identifier: GPL-3.0-or-later

//! Drawing tablets (roadmap M22.155): a tablet and its pad handed to a
//! client's tablet seat as they are plugged and taken away as they go, a
//! stylus seen, in a window of a client that takes it through tablet-v2 --
//! its tip held by the window it went down on, its buttons, the pointer's
//! cursor following it alone --, in one of a client that takes none as the
//! pointer, its tip the left button; the pad heard where the keyboard is,
//! by a tablet seat bound late too; and every tool taken from its client
//! as the session leaves the front, a stroke ended as its window goes, and
//! one through the pointer across a lock.

use std::rc::Rc;

use atomos_compositor::input::Event;
use atomos_compositor::input::tablet::{Plugged, ToolAxes, ToolFrame, ToolSeen};
use atomos_wayland::tablet::{Control, GroupInfo, TabletInfo};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::tablet::client::zwp_tablet_manager_v2::ZwpTabletManagerV2;
use atomos_wayland_protocols::tablet::client::zwp_tablet_seat_v2::ZwpTabletSeatV2;
use atomos_wayland_protocols::tablet::server::zwp_tablet_tool_v2::Type as ToolType;

use super::common::desktop::active;
use super::common::devices::{FakeDevices, Queued};
use super::common::lock::{lock_client, lock_screen, unlock};
use super::common::logind::{Keeping, LogindStandIn, seat_with, system_bus};
use super::common::world::{Window, World, id, location};
use super::{KEY_LEFTMETA, RED, popup, seated, seated_on};

/// The reader's number of the tablet.
const TABLET: u32 = 1;

/// The reader's number of its pad.
const PAD: u32 = 2;

/// The reader's number of the stylus.
const STYLUS: u32 = 3;

/// The kernel's `BTN_STYLUS`, the stylus's lower button.
const BTN_STYLUS: u32 = 0x14b;

/// A tablet seat of the client's, bound to `seat`.
fn tablet_seat(
    world: &mut World,
    seat: &wayland_client::protocol::wl_seat::WlSeat,
) -> ZwpTabletSeatV2 {
    let manager: ZwpTabletManagerV2 = world.bind("zwp_tablet_manager_v2", 2);
    let tablet_seat = manager.get_tablet_seat(seat, &world.handle(), ());
    world.pump();
    tablet_seat
}

/// The tablet and its pad as the reader describes them: the pad first, as
/// udev may find it before its tablet, then the tablet, then the pad again.
fn described() -> [Plugged; 3] {
    let pad = Plugged::Pad {
        device: PAD,
        tablet: TABLET,
        path: WireString::try_from(String::from("/dev/input/event8")).expect("a path"),
        buttons: 2,
        groups: vec![GroupInfo {
            buttons: vec![0, 1],
            rings: 1,
            strips: 1,
            dials: 1,
            modes: 2,
            mode: 0,
        }],
    };
    let tablet = Plugged::Tablet {
        device: TABLET,
        info: TabletInfo {
            name: WireString::try_from(String::from("Wacom Intuos Pro M Pen")).expect("a name"),
            vendor: 0x056a,
            product: 0x0357,
            path: WireString::try_from(String::from("/dev/input/event7")).expect("a path"),
            bus: None,
        },
    };
    [pad.clone(), tablet, pad]
}

/// The stylus seen over the tablet.
fn stylus_seen() -> Event {
    Event::ToolSeen {
        time_us: 0,
        tool: STYLUS,
        seen: ToolSeen {
            tablet: TABLET,
            kind: ToolType::Pen,
            serial: 5,
            wacom_id: 0x0802,
            axes: ToolAxes {
                pressure: true,
                wheel: true,
                ..ToolAxes::default()
            },
        },
    }
}

/// The tablet and its pad plugged -- the pad first, whose tablet is not
/// known yet, so not handed out -- and the stylus seen.
fn plugged(world: &mut World) {
    for plugged in described() {
        world.session.desktop_mut().tablet_plugged(plugged);
    }
    world.session.flush();
    world.pump();
    world.input(stylus_seen());
    // Seen again: nothing more.
    world.input(stylus_seen());
}

/// The stylus's frame at `x`, `y`, pressing `pressure`, coming or going
/// where `proximity` says, its tip where `tip` says.
fn frame(
    world: &mut World,
    (x, y): (f64, f64),
    pressure: u16,
    proximity: Option<bool>,
    tip: Option<bool>,
) {
    world.input(Event::Tool {
        time_us: world.now_us(),
        tool: STYLUS,
        frame: ToolFrame {
            x,
            y,
            pressure,
            proximity,
            tip,
            ..ToolFrame::default()
        },
    });
}

/// The stylus's lower button pressed or released.
fn stylus_button(world: &mut World, pressed: bool) {
    world.input(Event::ToolButton {
        time_us: world.now_us(),
        tool: STYLUS,
        button: BTN_STYLUS,
        pressed,
    });
}

/// The lines heard since the last call that start with one of `kinds`,
/// taken with the rest.
fn heard(world: &mut World, kinds: &[&str]) -> Vec<String> {
    world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| kinds.iter().any(|kind| line.starts_with(kind)))
        .collect()
}

/// A world whose client has a tablet seat and a window shown, the
/// tablet, its pad and its stylus plugged, nothing heard since: the
/// window's surface, and a point on it 10 and 20 pixels from its corner.
fn drawing() -> (World, Window, u32, (f64, f64)) {
    let (mut world, seated) = seated();
    let _tablet_seat = tablet_seat(&mut world, &seated.seat);
    plugged(&mut world);
    assert_eq!(
        heard(&mut world, &["tablet", "tool", "pad", "group"]),
        [
            "tablet added",
            "tablet id 056a:0357",
            "tablet done",
            "pad added",
            "group modes 2",
            "pad done",
            "tool added",
            "tool done",
        ]
    );
    let window = world.shown(200, 160, RED);
    let surface = id(&window.surface);
    assert_eq!(active(&world), Some(surface));
    // The pad follows the keyboard to the window.
    assert_eq!(
        heard(&mut world, &["pad"]),
        [format!("pad enter {surface}")]
    );
    let (left, top) = location(&world, &window).expect("placed");
    (
        world,
        window,
        surface,
        (f64::from(left) + 10.0, f64::from(top) + 20.0),
    )
}

/// Verifies: M22.155. Technique: state transition of a stylus (seen, near
/// a window, down, moved off it, up, a button, gone, its tablet gone).
/// Oracle: tablet-v2 of wayland-protocols 1.50 and Mutter's
/// `MetaWaylandTabletSeat` (a tool's implicit grab while its tip is down).
#[test]
fn a_stylus_draws_in_the_window_of_a_client_that_takes_it() {
    let (mut world, _window, surface, (x, y)) = drawing();
    // A tool over a device that is no tablet: not handed out.
    world.input(Event::ToolSeen {
        time_us: 0,
        tool: 8,
        seen: ToolSeen {
            tablet: PAD,
            kind: ToolType::Pen,
            serial: 0,
            wacom_id: 0,
            axes: ToolAxes::default(),
        },
    });
    frame(&mut world, (x, y), 0, Some(true), None);
    assert_eq!(
        heard(&mut world, &["tool"]),
        [
            format!("tool in {surface}"),
            "tool frame".to_owned(),
            "tool motion 10 20".to_owned(),
            "tool pressure 0".to_owned(),
            "tool frame".to_owned(),
        ]
    );
    // The pointer follows it.
    assert_eq!(world.session.desktop().pointer_position(), (x, y));
    frame(&mut world, (x, y), 30_000, None, Some(true));
    assert_eq!(
        heard(&mut world, &["tool"]),
        [
            "tool motion 10 20",
            "tool pressure 30000",
            "tool down",
            "tool frame"
        ]
    );
    // Held by the window while down, wherever it goes.
    frame(&mut world, (x - 30.0, y + 300.0), 100, None, None);
    assert_eq!(
        heard(&mut world, &["tool"]),
        ["tool motion -20 320", "tool pressure 100", "tool frame"]
    );
    frame(&mut world, (x, y), 0, None, Some(false));
    stylus_button(&mut world, true);
    stylus_button(&mut world, false);
    assert_eq!(
        heard(&mut world, &["tool"]),
        [
            "tool motion 10 20",
            "tool pressure 0",
            "tool up",
            "tool frame",
            "tool button 331 true",
            "tool frame",
            "tool button 331 false",
            "tool frame",
        ]
    );
    // Over the background, which no client takes: out.
    frame(&mut world, (1.0, 1.0), 0, None, None);
    assert_eq!(heard(&mut world, &["tool"]), ["tool out", "tool frame"]);
    // Back over the window, and away from the tablet there: out.
    frame(&mut world, (x, y), 0, None, None);
    let _ = world.told.take_heard();
    frame(&mut world, (x, y), 0, Some(false), None);
    assert_eq!(heard(&mut world, &["tool"]), ["tool out", "tool frame"]);
    // A device never plugged goes: nothing.
    world.input(Event::TabletGone {
        time_us: 0,
        device: 99,
    });
    // The tablet unplugged: its stylus and its pad go with it.
    world.input(Event::TabletGone {
        time_us: 0,
        device: TABLET,
    });
    world.input(Event::TabletGone {
        time_us: 0,
        device: PAD,
    });
    assert_eq!(
        heard(&mut world, &["tablet", "tool", "pad"]),
        ["tool removed", "pad leave", "pad removed", "tablet removed"]
    );
    // A tool of a tablet gone, a frame of a tool unknown: nothing.
    world.input(Event::ToolSeen {
        time_us: 0,
        tool: 7,
        seen: ToolSeen {
            tablet: TABLET,
            kind: ToolType::Eraser,
            serial: 0,
            wacom_id: 0,
            axes: ToolAxes::default(),
        },
    });
    frame(&mut world, (x, y), 0, Some(true), None);
    stylus_button(&mut world, true);
    assert_eq!(heard(&mut world, &["tool"]), Vec::<String>::new());
}

/// Verifies: M22.155. Technique: state transition of the pointer's focus
/// as a stylus comes near the window of a client that takes it, draws, and
/// goes. Oracle: Mutter, whose tool's events end with the client that
/// takes them through tablet-v2 (`meta-wayland-tablet-tool.c`,
/// `CLUTTER_EVENT_STOP`): that client hears no pointer while the tool is
/// near, the cursor moving alone; the tool's press grants its client a
/// menu's grab (`meta_wayland_seat_can_popup`); the pointer's focus is the
/// surface under it again once the tool is gone.
#[test]
fn a_client_that_takes_the_stylus_hears_no_pointer_while_it_is_near() {
    let (mut world, seated) = seated();
    let _tablet_seat = tablet_seat(&mut world, &seated.seat);
    plugged(&mut world);
    let window = world.shown(200, 160, RED);
    let surface = id(&window.surface);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 10.0, f64::from(top) + 20.0);
    // The pointer on the window first.
    world.point(x + 5.0, y);
    let _ = world.told.take_heard();
    frame(&mut world, (x, y), 0, Some(true), None);
    // The pointer left the window before the tool came in.
    assert_eq!(
        heard(&mut world, &["pointer", "motion", "tool in"]),
        [
            format!("pointer leave {surface}"),
            format!("tool in {surface}")
        ]
    );
    frame(&mut world, (x + 1.0, y), 30_000, None, Some(true));
    frame(&mut world, (x + 1.0, y), 0, None, Some(false));
    // The cursor moved alone, to where the tool is.
    assert_eq!(world.session.desktop().pointer_position(), (x + 1.0, y));
    assert_eq!(
        heard(
            &mut world,
            &["pointer", "motion", "button", "tool down", "tool up"]
        ),
        ["tool down", "tool up"]
    );
    // The tool's press grants its client a menu's grab, though the pointer
    // is nobody's.
    let serial = world.told.pressed.expect("the tool's down told");
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (100, 100, 40, 30),
        Some(serial),
    );
    assert!(world.session.desktop().popups()[0].grab.is_some());
    let _ = world.told.take_heard();
    // The tool gone: the pointer's focus is the surface under it again.
    frame(&mut world, (x + 1.0, y), 0, Some(false), None);
    assert_eq!(
        heard(&mut world, &["pointer", "motion", "tool out"]),
        [
            "tool out".to_owned(),
            format!("pointer enter {surface} 11 20")
        ]
    );
}

/// Verifies: M22.155. Technique: state transition of a tablet seat bound
/// after the window has the keyboard. Oracle: tablet-v2 (a pad's `enter`,
/// then its groups' `mode_switch`) and Mutter's pad focused with the
/// keyboard: the new seat's pad enters the window at once.
#[test]
fn a_tablet_seat_bound_late_hears_the_pad_where_the_keyboard_is() {
    let (mut world, seated) = seated();
    plugged(&mut world);
    let window = world.shown(200, 160, RED);
    let surface = id(&window.surface);
    let _ = world.told.take_heard();
    let _tablet_seat = tablet_seat(&mut world, &seated.seat);
    assert_eq!(
        heard(&mut world, &["pad enter", "group mode "]),
        [format!("pad enter {surface}"), "group mode 0".to_owned()]
    );
}

/// Verifies: M22.155. Technique: equivalence partitioning by control (a
/// button, a ring, a strip, a dial, a mode; a pad never plugged). Oracle:
/// tablet-v2's `zwp_tablet_pad_v2` and its group's controls, and Mutter's
/// pad focused with the keyboard.
#[test]
fn a_pad_s_controls_are_heard_where_the_keyboard_is() {
    let (mut world, _window, _surface, _at) = drawing();
    for event in [
        Event::PadButton {
            time_us: 1,
            pad: PAD,
            button: 1,
            pressed: true,
        },
        Event::PadControl {
            time_us: 2,
            pad: PAD,
            control: Control::Ring {
                index: 0,
                angle: Some(90.0),
            },
        },
        Event::PadControl {
            time_us: 3,
            pad: PAD,
            control: Control::Strip {
                index: 0,
                position: Some(512),
            },
        },
        Event::PadControl {
            time_us: 4,
            pad: PAD,
            control: Control::Dial {
                index: 0,
                value120: 120,
            },
        },
        Event::PadMode {
            time_us: 5,
            pad: PAD,
            group: 0,
            mode: 1,
        },
        // A pad never plugged: nothing.
        Event::PadButton {
            time_us: 6,
            pad: 9,
            button: 0,
            pressed: true,
        },
        Event::PadControl {
            time_us: 7,
            pad: 9,
            control: Control::Dial {
                index: 0,
                value120: 120,
            },
        },
        Event::PadMode {
            time_us: 8,
            pad: 9,
            group: 0,
            mode: 1,
        },
    ] {
        world.input(event);
    }
    assert_eq!(
        heard(&mut world, &["pad", "ring", "strip", "dial", "group"]),
        [
            "pad button 1 true",
            "ring angle 90",
            "strip position 512",
            "dial delta 120",
            "group mode 1",
        ]
    );
}

/// Verifies: M22.155. Technique: equivalence partitioning by client (one
/// with no tablet seat), and state transition of the tip. Oracle: Mutter,
/// whose tool handler ends an event only where a client of the tool has
/// the focus (`meta-wayland-tablet-tool.c`), so that for one that takes no
/// tablet it is the pointer's: the tip the primary button; `BTN_STYLUS`
/// the middle, decision 0116's choice.
#[test]
fn a_client_that_takes_no_tablet_hears_the_stylus_as_the_pointer() {
    let (mut world, _seated) = seated();
    plugged(&mut world);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 10.0, f64::from(top) + 20.0);
    let _ = world.told.take_heard();
    frame(&mut world, (x, y), 0, Some(true), None);
    frame(&mut world, (x, y), 0, None, Some(true));
    // The same tip again changes nothing.
    frame(&mut world, (x, y), 0, None, Some(true));
    stylus_button(&mut world, true);
    // Gone with its tip down and its button held: both let go.
    frame(&mut world, (x, y), 0, Some(false), None);
    // The button's release after, and a press while away: nobody's.
    stylus_button(&mut world, false);
    stylus_button(&mut world, true);
    assert_eq!(
        heard(&mut world, &["button"]),
        [
            "button 272 pressed",
            "button 274 pressed",
            "button 272 released",
            "button 274 released",
        ]
    );
    // The pointer is where the stylus was.
    assert_eq!(world.session.desktop().pointer_position(), (x, y));
    // Near again, holding nothing, as the session leaves the front: let go,
    // and nothing to release.
    frame(&mut world, (x, y), 0, Some(true), None);
    world.session.desktop_mut().set_in_front(false, 0);
    world.pump();
    assert_eq!(heard(&mut world, &["button"]), Vec::<String>::new());
}

/// Verifies: M22.155. Technique: state transition. Oracle: the session
/// leaving its seat's front lets every device go, as Mutter's does --
/// a tool's buttons released before it leaves, as tablet-v2 asks; a tool
/// comes back to its client as it moves again.
#[test]
fn the_session_leaving_the_front_takes_the_stylus_from_its_client() {
    let (mut world, seated) = seated();
    let _tablet_seat = tablet_seat(&mut world, &seated.seat);
    plugged(&mut world);
    let window = world.shown(200, 160, RED);
    let surface = id(&window.surface);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 30.0, f64::from(top) + 30.0);
    frame(&mut world, (x, y), 0, Some(true), None);
    frame(&mut world, (x, y), 0, None, Some(true));
    stylus_button(&mut world, true);
    let _ = world.told.take_heard();
    world.session.desktop_mut().set_in_front(false, 0);
    world.pump();
    // Its button let go before it leaves, as tablet-v2 asks.
    assert_eq!(
        heard(&mut world, &["tool"]),
        [
            "tool button 331 false",
            "tool frame",
            "tool up",
            "tool out",
            "tool frame"
        ]
    );
    // Away: a frame is nobody's; the button's release, told already,
    // neither.
    frame(&mut world, (x, y), 0, None, None);
    stylus_button(&mut world, false);
    assert_eq!(heard(&mut world, &["tool"]), Vec::<String>::new());
    world.session.desktop_mut().set_in_front(true, 0);
    frame(&mut world, (x, y), 0, None, None);
    assert_eq!(
        heard(&mut world, &["tool"])[0],
        format!("tool in {surface}")
    );
}

/// Verifies: M22.155. Technique: state transition. Oracle: gnome-shell's
/// overview, whose background taken by a press leaves it, as a touch's
/// does; the tip's down and up reach no client.
#[test]
fn a_stylus_s_tip_on_the_overview_s_background_leaves_it_and_reaches_no_client() {
    let (mut world, _window, _surface, _at) = drawing();
    world.tap(KEY_LEFTMETA);
    world.until_session(
        |session| session.desktop().is_overview_shown(),
        "the overview",
    );
    let _ = world.told.take_heard();
    frame(&mut world, (2.0, 2.0), 0, Some(true), None);
    frame(&mut world, (2.0, 2.0), 0, None, Some(true));
    world.until_session(
        |session| !session.desktop().is_overview_shown(),
        "the overview left",
    );
    frame(&mut world, (2.0, 2.0), 0, None, Some(false));
    assert_eq!(
        heard(&mut world, &["tool down", "tool up", "button"]),
        Vec::<String>::new()
    );
}

/// Verifies: M22.155. Technique: state transition of a stroke whose
/// window goes. Oracle: tablet-v2 (a tool's down and up on one focus, its
/// buttons let go before it leaves); the stroke ends with its surface, its
/// client told so, and the tool presses anew only as its tip goes down
/// again -- the tip's and the button's real releases reach no one.
#[test]
fn a_stroke_whose_window_goes_ends_and_the_next_down_draws_in_another() {
    let (mut world, window, _surface, (x, y)) = drawing();
    frame(&mut world, (x, y), 0, Some(true), None);
    frame(&mut world, (x, y), 0, None, Some(true));
    stylus_button(&mut world, true);
    let _ = world.told.take_heard();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    frame(&mut world, (x + 5.0, y), 0, None, None);
    // Its client told the stroke ended, though the surface is gone: the
    // button let go, the tip up, the tool out.
    assert_eq!(
        heard(&mut world, &["tool button", "tool up", "tool out"]),
        ["tool button 331 false", "tool up", "tool out"]
    );
    frame(&mut world, (x + 5.0, y), 0, None, Some(false));
    stylus_button(&mut world, false);
    let other = world.shown(200, 160, RED);
    let surface = id(&other.surface);
    let (left, top) = location(&world, &other).expect("placed");
    let at = (f64::from(left) + 10.0, f64::from(top) + 20.0);
    frame(&mut world, at, 0, None, None);
    frame(&mut world, at, 0, None, Some(true));
    assert_eq!(
        heard(&mut world, &["tool", "button"])
            .into_iter()
            .filter(|line| !line.starts_with("tool motion") && !line.starts_with("tool pressure"))
            .filter(|line| line != "tool frame")
            .collect::<Vec<_>>(),
        [format!("tool in {surface}"), "tool down".to_owned()]
    );
}

/// Verifies: M22.155. Technique: state transition of a stroke through the
/// pointer across a lock. Oracle: Mutter's pointer, whose buttons held as
/// the session locks -- the tip's and a stylus button's -- reach nobody,
/// their releases neither; the stylus's next tip down is the window's
/// button again once unlocked.
#[test]
fn a_stroke_through_the_pointer_across_a_lock_leaves_no_button_held() {
    let (mut world, _seated) = seated();
    plugged(&mut world);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 10.0, f64::from(top) + 20.0);
    frame(&mut world, (x, y), 0, Some(true), None);
    frame(&mut world, (x, y), 0, None, Some(true));
    stylus_button(&mut world, true);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    stylus_button(&mut world, false);
    frame(&mut world, (x, y), 0, None, Some(false));
    unlock(&mut world, &mut locker);
    let _ = world.told.take_heard();
    frame(&mut world, (x, y), 0, None, Some(true));
    frame(&mut world, (x, y), 0, None, Some(false));
    assert_eq!(
        heard(&mut world, &["button"]),
        ["button 272 pressed", "button 272 released"]
    );
}

/// Verifies: M22.155. Technique: state transition through the session's
/// read of its devices. Oracle: the reader's rule, a tablet plugged known
/// before any of its events (`Devices::take_plugged`).
#[test]
fn a_tablet_plugged_as_the_devices_are_read_is_handed_out_before_its_stylus() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let (mut world, seated) = seated_on(seat_with(&bus, devices));
    let _tablet_seat = tablet_seat(&mut world, &seated.seat);
    // Read in one turn: the stylus over the tablet the same read plugged.
    played.borrow_mut().plugged.extend(described());
    played.borrow_mut().queue.push(Queued::Event(stylus_seen()));
    world
        .session
        .read_devices(world.now_us())
        .expect("the devices read");
    world.pump();
    assert_eq!(
        heard(&mut world, &["tablet", "tool", "pad"]),
        [
            "tablet added",
            "tablet id 056a:0357",
            "tablet done",
            "pad added",
            "pad done",
            "tool added",
            "tool done",
        ]
    );
}
