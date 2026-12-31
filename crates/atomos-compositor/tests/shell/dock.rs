// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's dock as the compositor moves it (the owner, 2026-12-29
//! 20:49): in from below and out below with the windows' passage, on its
//! clock and at every frame of it; out below while the component's search
//! shows its results, and back when it is emptied; out of sight, drawn
//! nowhere and taking no pointer -- read frame by frame from what the
//! frame draws, from what the component hears, and from the screen,
//! against golden pictures at the start, the middle and the end of each
//! motion on two outputs.

use std::path::PathBuf;

use atomos_compositor::desktop::{ANIMATION_US, Drawn, ShellSurface};
use atomos_compositor::input::Event;
use atomos_wayland::geometry::{Logical, Point, Rectangle};
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::Resource as _;
use gtk::{gdk, glib, prelude::*};
use wayland_client::protocol::wl_compositor;

use super::common::world::{Guest, Window, World, frames as counted_frames, passed};
use super::{BTN_LEFT, KEY_LEFTMETA, each_frame, part, rect};

/// The dock's colour in the test's component: gnome-shell's dash,
/// `#38383b`, opaque.
const DOCK: u32 = 0xff38_383b;

/// The search's colour in the test's component.
const SEARCH: u32 = 0xff50_5055;

/// The overview's component of the tests, of the output's size: a search
/// along its top, a dock above its bottom edge, nothing drawn elsewhere --
/// both its input region --, its areas told the compositor.
struct Component {
    guest: Guest,
    /// Its window, held while the test runs.
    _window: Window,
    shell: AtomosDesktopShellV1,
    /// The windows' area it leaves free.
    windows: Rectangle<Logical>,
    /// Its dock's rectangle.
    dock: Rectangle<Logical>,
}

/// Whether `rect` holds the point `x`, `y`.
fn painted_at(rect: Rectangle<Logical>, x: i32, y: i32) -> bool {
    rect.contains(Point::new(x, y))
}

impl Component {
    /// The component on the output of `world`, `width` x `height`.
    fn new(world: &mut World, width: i32, height: i32) -> Self {
        let search = rect(width / 4, 8, width / 2, 24);
        let dock = rect(width / 4, height - 48, width / 2, 40);
        let windows = rect(0, 40, width, height - 96);
        let mut guest = world.shell(ShellRole::Overview);
        let (window, shell) = world.as_guest(&mut guest, |world| {
            let _seat = world.seat();
            let window = world.window();
            let buffer = world.painted(width, height, |x, y| {
                if painted_at(dock, x, y) {
                    DOCK
                } else if painted_at(search, x, y) {
                    SEARCH
                } else {
                    0
                }
            });
            let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
            let region = compositor.create_region(&world.handle(), ());
            for taking in [search, dock] {
                region.add(
                    taking.location.x,
                    taking.location.y,
                    taking.size.width,
                    taking.size.height,
                );
            }
            window.surface.set_input_region(Some(&region));
            window.surface.attach(Some(&buffer), 0, 0);
            window.surface.damage_buffer(0, 0, width, height);
            passed(world, &window.surface);
            let shell = world.bind::<AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
            (window, shell)
        });
        let mut component = Self {
            guest,
            _window: window,
            shell,
            windows,
            dock,
        };
        component.tell(world, true);
        component
    }

    /// Tells the compositor its areas: the windows' while `windows`, none
    /// while its search shows its results; its dock's always.
    fn tell(&mut self, world: &mut World, windows: bool) {
        let windows = if windows {
            self.windows
        } else {
            rect(0, 0, 0, 0)
        };
        let (shell, dock) = (&self.shell, self.dock);
        world.as_guest(&mut self.guest, |world| {
            shell.set_overview_areas(
                windows.location.x,
                windows.location.y,
                windows.size.width,
                windows.size.height,
                0,
                0,
                0,
                0,
                dock.location.x,
                dock.location.y,
                dock.size.width,
                dock.size.height,
            );
            world.pump();
        });
        world.pump();
    }

    /// What the component heard since it was last asked.
    fn heard(&mut self, world: &mut World) -> Vec<String> {
        world.as_guest(&mut self.guest, |world| {
            world.pump();
            world.told.take_heard()
        })
    }
}

/// How far down the dock's band is drawn in the frame shown -- none where
/// it is not drawn -- and whether anything of the component is drawn
/// above it.
fn band(world: &World, dock: Rectangle<Logical>) -> (Option<i32>, bool) {
    let desktop = world.session.desktop();
    let surface = part(world, ShellSurface::Overview)
        .toplevel
        .wl_surface()
        .id();
    let mut band = None;
    let mut rest = false;
    for drawn in desktop.visible(desktop.areas()[0]) {
        if let Drawn::Texture {
            surface: Some(id),
            place,
            shown,
            ..
        } = drawn
            && id == surface
        {
            if shown.location.y >= dock.location.y {
                band = Some(place.location.y);
            } else {
                rest = true;
            }
        }
    }
    (band, rest)
}

/// Where the band is drawn `way` of the way in, `height` its height: as far
/// down as the dock is out, rounded to a whole pixel.
fn offset(way: f64, height: i32) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a share of a band's height on the tests' output"
    )]
    let offset = ((1.0 - way) * f64::from(height)).round() as i32;
    offset
}

/// One frame of a motion of the dock.
#[derive(Debug, Clone, Copy, PartialEq)]
struct DockFrame {
    /// Its predicted presentation.
    at_us: i64,
    /// How far the overview was open.
    passage: f64,
    /// How far the dock was in.
    way: f64,
    /// How far down its band was drawn.
    band: Option<i32>,
    /// Whether the rest of the component was drawn.
    rest: bool,
}

/// The frames drawn until nothing moves, with nothing else to wake the
/// session, each read as it is drawn -- or found unchanged -- by the
/// session's count of frames; `each` sees the world after each.
fn dock_frames(
    world: &mut World,
    dock: Rectangle<Logical>,
    mut each: impl FnMut(&mut World),
) -> Vec<DockFrame> {
    let until_us = world.now_us() + 10 * ANIMATION_US;
    let mut drawn = Vec::new();
    let mut counted = counted_frames(&world.session);
    while world.now_us() < until_us && world.step() {
        if counted_frames(&world.session) == counted {
            continue;
        }
        counted = counted_frames(&world.session);
        let desktop = world.session.desktop();
        let (passage, way) = (desktop.overview_progress(), desktop.overview_dock());
        let (band, rest) = band(world, dock);
        drawn.push(DockFrame {
            at_us: desktop.frame_time_us(),
            passage,
            way,
            band,
            rest,
        });
        each(world);
        if !world.session.desktop().is_animating() {
            break;
        }
    }
    drawn
}

/// `count` frames drawn, with nothing else to wake the session.
fn frames_drawn(world: &mut World, count: u64) {
    let until = counted_frames(&world.session) + count;
    while counted_frames(&world.session) < until && world.step() {}
    assert_eq!(counted_frames(&world.session), until, "frames drawn");
}

/// The Super key pressed and let go, as the seat hands it on: when it was
/// let go.
fn super_key(world: &mut World) -> i64 {
    for pressed in [true, false] {
        let time_us = world.now_us();
        world.session.input(
            Event::Key {
                time_us,
                code: KEY_LEFTMETA,
                pressed,
            },
            time_us,
        );
    }
    world.now_us()
}

/// Holds `frames` to one refresh apart each: no frame dropped.
fn every_refresh(world: &World, frames: &[DockFrame]) {
    let refresh_us = world.session.clock().refresh_interval_us();
    assert!(
        frames
            .windows(2)
            .all(|pair| pair[1].at_us - pair[0].at_us == refresh_us),
        "{frames:?}"
    );
}

/// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
///
/// The owner's words of 2026-12-29 20:49 on the dock, on the test's clock;
/// the specification is atomos-desktop-shell-v1.xml's `set_overview_areas`
/// and the passage.
///
/// Super: the dock comes in from below with the windows' move, at every
/// frame exactly as far as the passage is, its band drawn as far down as
/// it is out; the first frame no later than a refresh after the key, and
/// every frame a refresh after the one before. Super again: it goes out
/// below with the passage, drawn alone while the rest of the component is
/// gone, and not at all once out.
#[test]
fn the_dock_comes_in_and_goes_out_with_the_passage_at_every_frame() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let _window = world.shown(100, 80, 0xffff_0000);
    let component = Component::new(&mut world, 320, 240);
    let height = 240 - component.dock.location.y;
    each_frame(&mut world, |_| {});
    let let_go_us = super_key(&mut world);
    let opening = dock_frames(&mut world, component.dock, |_| {});
    let first = opening.first().expect("a frame drawn");
    assert!(
        (1..=world.session.clock().refresh_interval_us()).contains(&(first.at_us - let_go_us)),
        "{opening:?} from {let_go_us}"
    );
    every_refresh(&world, &opening);
    assert!(opening.len() > 2, "{opening:?}");
    for frame in &opening {
        assert!((frame.way - frame.passage).abs() < 1e-9, "{frame:?}");
        let out = offset(frame.way, height);
        assert_eq!(frame.band, (out < height).then_some(out), "{frame:?}");
        assert!(frame.rest, "{frame:?}");
    }
    assert_eq!(opening.last().map(|frame| frame.band), Some(Some(0)));
    super_key(&mut world);
    let leaving = dock_frames(&mut world, component.dock, |_| {});
    every_refresh(&world, &leaving);
    for frame in &leaving {
        assert!((frame.way - frame.passage).abs() < 1e-9, "{frame:?}");
        let out = offset(frame.way, height);
        assert_eq!(frame.band, (out < height).then_some(out), "{frame:?}");
        assert!(!frame.rest, "{frame:?}");
    }
    assert_eq!(
        leaving.last().map(|frame| (frame.band, frame.rest)),
        Some((None, false))
    );
}

/// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
///
/// The owner's words of 2026-12-29 20:49 on the dock; the specification
/// is atomos-desktop-shell-v1.xml's `set_overview_areas`.
///
/// The first character typed -- the windows' area given to the results --
/// takes the dock out below, on the move's curve at every refresh; out, it
/// is drawn nowhere and a press where it was reaches no surface of the
/// shell's and leaves the overview, as a press on empty space does. The
/// search emptied brings it back, from below, taking no pointer as it
/// moves; come to rest, it takes the pointer that rested where it comes,
/// and a press there reaches the component.
#[test]
fn the_dock_goes_out_below_while_searching_takes_no_pointer_there_and_comes_back() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let _window = world.shown(100, 80, 0xffff_0000);
    let mut component = Component::new(&mut world, 320, 240);
    let dock = component.dock;
    world.session.desktop_mut().set_overview(true);
    dock_frames(&mut world, dock, |_| {});
    let (x, y) = (
        f64::from(dock.location.x + dock.size.width / 2),
        f64::from(dock.location.y + dock.size.height / 2),
    );
    // Searching: out below, falling at every frame.
    component.tell(&mut world, false);
    let out = dock_frames(&mut world, dock, |_| {});
    every_refresh(&world, &out);
    assert!(
        out.windows(2).all(|pair| pair[1].way <= pair[0].way),
        "{out:?}"
    );
    assert!(
        out.iter().any(|frame| frame.way > 0.0 && frame.way < 1.0),
        "{out:?}"
    );
    assert_eq!(
        out.last().map(|frame| (frame.band, frame.rest)),
        Some((None, true))
    );
    component.heard(&mut world);
    world.point(x, y);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    let heard = component.heard(&mut world);
    assert!(
        !heard
            .iter()
            .any(|line| line.starts_with("button") || line.starts_with("pointer enter")),
        "{heard:?}"
    );
    assert!(!world.session.desktop().is_overview_shown());
    dock_frames(&mut world, dock, |_| {});
    // Opened again, its search emptied as it opens: in with the passage.
    world.session.desktop_mut().set_overview(true);
    component.tell(&mut world, true);
    dock_frames(&mut world, dock, |_| {});
    assert!((world.session.desktop().overview_dock() - 1.0).abs() < 1e-9);
    // Searching, then emptied half way out: it comes back from where it is,
    // and takes no pointer as it moves -- not where it is drawn, not where
    // it comes to rest.
    component.tell(&mut world, false);
    frames_drawn(&mut world, 4);
    component.tell(&mut world, true);
    frames_drawn(&mut world, 2);
    let way = world.session.desktop().overview_dock();
    assert!(way > 0.0 && way < 1.0, "{way}");
    let (moved, _) = band(&world, dock);
    let moved = moved.expect("the band drawn");
    assert!(moved > 0, "{moved}");
    world.point(5.0, 5.0);
    component.heard(&mut world);
    world.point(x, y + f64::from(moved));
    world.point(x, y);
    let heard = component.heard(&mut world);
    assert!(
        !heard.iter().any(|line| line.starts_with("pointer enter")),
        "{heard:?} at {moved}"
    );
    // Come to rest under the pointer resting there, the dock takes it: the
    // component hears it enter at the point of its dock, though the pointer
    // did not move.
    let back = dock_frames(&mut world, dock, |_| {});
    assert!(
        back.windows(2).all(|pair| pair[1].way >= pair[0].way),
        "{back:?}"
    );
    assert_eq!(back.last().map(|frame| frame.band), Some(Some(0)));
    let heard = component.heard(&mut world);
    let entered = format!(" {x} {y}");
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with("pointer enter") && line.ends_with(&entered)),
        "{heard:?}"
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    let heard = component.heard(&mut world);
    assert!(
        heard.iter().any(|line| line.starts_with("button")),
        "{heard:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
}

/// A press of the left button at `x`, `y` and its release: what the
/// component heard of it, the pointer's comings and goings before it
/// forgotten.
fn pressed_at(world: &mut World, component: &mut Component, x: f64, y: f64) -> Vec<String> {
    world.point(x, y);
    component.heard(world);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    component.heard(world)
}

/// Whether `heard` holds the component's press at `x`, `y` of its surface:
/// the pointer entering there, and the button.
fn took_press(heard: &[String], x: f64, y: f64) -> bool {
    let entered = format!(" {x} {y}");
    heard
        .iter()
        .any(|line| line.starts_with("pointer enter") && line.ends_with(&entered))
        && heard.iter().any(|line| line.starts_with("button"))
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// The specification is atomos-desktop-shell-v1.xml's
/// `set_overview_areas`: a press on the band coming in reaches the
/// component where the band comes to rest; a press on the band going out
/// reaches no one (the coordinator's ruling with the firstoverviewclick
/// block, 2026-12-29: a press is judged where the thing comes to rest, not
/// at a place it only passes).
///
/// A click on the dock as it slides in with the opening, and as it slides
/// back after the search is emptied, is the component's at the point of
/// its dock at rest, and the overview stays; a click on the dock as it
/// slides out for a search, where it rests or where it is drawn, and as it
/// goes out with the overview, reaches no one and leaves nothing.
#[test]
fn a_press_on_the_moving_dock_is_its_own_where_it_comes_to_rest_and_no_one_s_as_it_goes() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let _window = world.shown(100, 80, 0xffff_0000);
    let mut component = Component::new(&mut world, 320, 240);
    let dock = component.dock;
    let (x, y) = (
        f64::from(dock.location.x + dock.size.width / 2),
        f64::from(dock.location.y + dock.size.height / 2),
    );
    let moving = |world: &World| {
        let way = world.session.desktop().overview_dock();
        way > 0.0 && way < 1.0
    };
    // Opening: in with the passage.
    each_frame(&mut world, |_| {});
    world.point(5.0, 5.0);
    super_key(&mut world);
    frames_drawn(&mut world, 3);
    assert!(moving(&world));
    let heard = pressed_at(&mut world, &mut component, x, y);
    assert!(took_press(&heard, x, y), "{heard:?}");
    assert!(world.session.desktop().is_overview_shown());
    dock_frames(&mut world, dock, |_| {});
    // Searching: out below; a press where it rests and where it is drawn
    // reaches no one, and the overview stays.
    component.tell(&mut world, false);
    frames_drawn(&mut world, 3);
    assert!(moving(&world));
    let heard = pressed_at(&mut world, &mut component, x, y);
    assert!(
        !heard.iter().any(|line| line.starts_with("button")),
        "{heard:?}"
    );
    let (moved, _) = band(&world, dock);
    let moved = f64::from(moved.expect("the band drawn"));
    let heard = pressed_at(&mut world, &mut component, x, y + moved);
    assert!(
        !heard.iter().any(|line| line.starts_with("button")),
        "{heard:?} at {moved}"
    );
    assert!(world.session.desktop().is_overview_shown());
    dock_frames(&mut world, dock, |_| {});
    // Emptied: back from below; the press is its own where it comes to rest.
    component.tell(&mut world, true);
    frames_drawn(&mut world, 3);
    assert!(moving(&world));
    let heard = pressed_at(&mut world, &mut component, x, y);
    assert!(took_press(&heard, x, y), "{heard:?}");
    assert!(world.session.desktop().is_overview_shown());
    dock_frames(&mut world, dock, |_| {});
    // Left: out with the passage, a press on it no one's.
    world.point(5.0, 5.0);
    super_key(&mut world);
    frames_drawn(&mut world, 3);
    assert!(moving(&world));
    let heard = pressed_at(&mut world, &mut component, x, y);
    assert!(
        !heard.iter().any(|line| line.starts_with("button")),
        "{heard:?}"
    );
    assert!(!world.session.desktop().is_overview_shown());
}

/// Verifies: R20.10. Technique: partition. Oracle: specification.
///
/// With reduced motion the dock is in or out at once, as every motion of
/// the compositor's is: the first frame after the key shows it in its
/// place, and the first after the search shows it out.
#[test]
fn with_reduced_motion_the_dock_is_in_or_out_at_once() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    world.session.desktop_mut().set_reduced_motion(true);
    let mut component = Component::new(&mut world, 320, 240);
    each_frame(&mut world, |_| {});
    super_key(&mut world);
    let opening = dock_frames(&mut world, component.dock, |_| {});
    assert_eq!(
        opening.first().map(|frame| frame.band),
        Some(Some(0)),
        "{opening:?}"
    );
    component.tell(&mut world, false);
    let out = dock_frames(&mut world, component.dock, |_| {});
    assert_eq!(out.first().map(|frame| frame.band), Some(None), "{out:?}");
}

/// Verifies: R20.7, R21.7. Technique: state-transition. Oracle: invariant.
///
/// The invariant is the decision 0257's: a motion turned round goes on
/// from where it is, so no frame moves the dock further than the move's
/// curve can in one refresh -- three times its share of the duration, the
/// steepest the ease-out cubic is.
///
/// The search taking the dock out, the overview left while it goes, and
/// opened again while the passage goes back: the dock goes on from where
/// it is at each turn, never jumping, and ends in its place.
#[test]
fn the_dock_turned_round_by_the_overview_and_the_search_goes_on_from_where_it_is() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let _window = world.shown(100, 80, 0xffff_0000);
    let mut component = Component::new(&mut world, 320, 240);
    let dock = component.dock;
    world.session.desktop_mut().set_overview(true);
    dock_frames(&mut world, dock, |_| {});
    component.tell(&mut world, false);
    let mut count = 0;
    let turned = dock_frames(&mut world, dock, |world| {
        count += 1;
        if count == 3 {
            world.session.desktop_mut().set_overview(false);
        }
        if count == 6 {
            world.session.desktop_mut().set_overview(true);
        }
    });
    every_refresh(&world, &turned);
    let refresh_us = world.session.clock().refresh_interval_us();
    #[expect(
        clippy::cast_precision_loss,
        reason = "a refresh and the duration in microseconds, both small"
    )]
    let step = 3.0 * refresh_us as f64 / ANIMATION_US as f64;
    assert!(
        turned
            .windows(2)
            .all(|pair| (pair[1].way - pair[0].way).abs() <= step + 1e-9),
        "{turned:?}"
    );
    assert!(turned.len() > 6, "{turned:?}");
    assert_eq!(turned.last().map(|frame| frame.band), Some(Some(0)));
}

/// Verifies: R21.7. Technique: partition. Oracle: specification.
///
/// The specification is atomos-desktop-shell-v1.xml's
/// `set_overview_areas`: with no dock's rectangle, the component's surface
/// is drawn whole, and nothing of it moves.
///
/// A component that says no dock: drawn whole and in its place at every
/// frame of the opening, and nowhere from the first frame the overview is
/// left, a pointer resting on it leaving it as the overview is.
#[test]
fn a_component_without_a_dock_is_drawn_whole_while_shown_and_nowhere_once_left() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let mut component = Component::new(&mut world, 320, 240);
    let dock = component.dock;
    component.dock = rect(0, 0, 0, 0);
    component.tell(&mut world, true);
    each_frame(&mut world, |_| {});
    super_key(&mut world);
    let whole = |world: &World| -> Vec<(i32, i32)> {
        let desktop = world.session.desktop();
        let surface = part(world, ShellSurface::Overview)
            .toplevel
            .wl_surface()
            .id();
        desktop
            .visible(desktop.areas()[0])
            .filter_map(|drawn| match drawn {
                Drawn::Texture {
                    surface: Some(id),
                    place,
                    shown,
                    ..
                } if id == surface => Some((place.location.y, shown.size.height)),
                _ => None,
            })
            .collect()
    };
    let mut opening = Vec::new();
    dock_frames(&mut world, dock, |world| opening.push(whole(world)));
    assert!(opening.len() > 2, "{opening:?}");
    assert!(
        opening.iter().all(|drawn| drawn.as_slice() == [(0, 240)]),
        "{opening:?}"
    );
    let (x, y) = (
        f64::from(dock.location.x + dock.size.width / 2),
        f64::from(dock.location.y + dock.size.height / 2),
    );
    world.point(x, y);
    let heard = component.heard(&mut world);
    assert!(
        heard.iter().any(|line| line.starts_with("pointer enter")),
        "{heard:?}"
    );
    super_key(&mut world);
    let mut leaving = Vec::new();
    dock_frames(&mut world, dock, |world| leaving.push(whole(world)));
    assert!(leaving.len() > 2, "{leaving:?}");
    assert!(leaving.iter().all(Vec::is_empty), "{leaving:?}");
    let heard = component.heard(&mut world);
    assert!(
        heard.iter().any(|line| line.starts_with("pointer leave")),
        "{heard:?}"
    );
}

/// The screen of `world`, `width` x `height`, held to the golden picture
/// `name`.
fn looks(world: &mut World, width: u32, height: u32, name: &str) {
    let pixels = world.session.screen().read().expect("the screen read back");
    let texture = gdk::MemoryTexture::new(
        i32::try_from(width).expect("a width"),
        i32::try_from(height).expect("a height"),
        gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_owned(pixels),
        usize::try_from(width * 4).expect("a stride"),
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/dock")
        .join(format!("{name}.png"));
    atomos_desktop_testkit::picture::compare(texture.upcast_ref(), &path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The frames of a motion of the dock, the screen held at its start -- the
/// first frame it moves in --, its middle -- the frame nearest half its
/// duration -- and its end to the golden pictures `<name>-start`,
/// `-middle` and `-end` of the output's size.
fn looks_through(world: &mut World, dock: Rectangle<Logical>, size: (u32, u32), name: &str) {
    let started = world.session.desktop().frame_time_us();
    let mut seen = [false, false];
    let last = dock_frames(world, dock, |world| {
        let at = world.session.desktop().frame_time_us();
        let moved = world.session.desktop().overview_dock();
        if !seen[0] && moved > 0.0 && moved < 1.0 {
            seen[0] = true;
            looks(world, size.0, size.1, &format!("{name}-start"));
        }
        if !seen[1] && at - started >= ANIMATION_US / 2 {
            seen[1] = true;
            looks(world, size.0, size.1, &format!("{name}-middle"));
        }
    });
    assert!(seen.iter().all(|seen| *seen), "{last:?}");
    looks(world, size.0, size.1, &format!("{name}-end"));
}

/// Verifies: R21.7. Technique: scenario. Oracle: approved.
///
/// The owner's words of 2026-12-29 20:49 on the dock, on two outputs; the
/// golden pictures blessed from the compositor's own frames and looked at.
///
/// The overview opening over two windows, the dock coming in from below
/// with them and the search fading in as far as the overview is open
/// (block workspacesfull's review, decision 6); then a search, the
/// windows fading and the dock going out below; then the search emptied,
/// both back -- at the start, the middle and the end of each, on an output
/// of 320 x 240 and one of 480 x 300.
#[test]
fn the_dock_looks_so_at_the_start_the_middle_and_the_end_of_each_motion() {
    for (width, height) in [(320_u32, 240_u32), (480, 300)] {
        let mut world = World::sized(width, height, 60_000);
        let (_seat, _keyboard, _pointer) = world.seat();
        let _red = world.shown(100, 80, 0xffff_0000);
        let _green = world.shown(120, 90, 0xff00_ff00);
        let (w, h) = (
            i32::try_from(width).expect("a width"),
            i32::try_from(height).expect("a height"),
        );
        let mut component = Component::new(&mut world, w, h);
        let size = (width, height);
        world.session.desktop_mut().set_overview(true);
        looks_through(
            &mut world,
            component.dock,
            size,
            &format!("opening-{width}"),
        );
        component.tell(&mut world, false);
        looks_through(
            &mut world,
            component.dock,
            size,
            &format!("searching-{width}"),
        );
        component.tell(&mut world, true);
        looks_through(
            &mut world,
            component.dock,
            size,
            &format!("emptied-{width}"),
        );
    }
}
